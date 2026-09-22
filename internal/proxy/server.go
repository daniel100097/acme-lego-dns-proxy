// Package proxy contains the authenticated, allowlisted HTTP API.
package proxy

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

const (
	defaultUsername         = "traefik"
	defaultRecordTTL        = 120 * time.Second
	defaultOperationTimeout = 30 * time.Second
	defaultMaxBodyBytes     = 4096
	challengePrefix         = "_acme-challenge."
)

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	valuePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

// DNSProvider is the part of a libdns provider used by the proxy. Both the
// Cloudflare and OVH libdns providers implement this interface.
type DNSProvider interface {
	libdns.RecordGetter
	libdns.RecordAppender
	libdns.RecordDeleter
}

// Config controls authentication and the records the API can modify.
//
// The API intentionally has no record-type field: it can only create or delete
// the TXT record used by an ACME DNS-01 challenge.
type Config struct {
	Username       string
	Password       string
	AllowedDomains []string

	RecordTTL        time.Duration
	OperationTimeout time.Duration
	MaxBodyBytes     int64
}

// NewHandler validates config and returns the proxy HTTP handler.
func NewHandler(config Config, provider DNSProvider) (http.Handler, error) {
	if provider == nil {
		return nil, errors.New("DNS provider is required")
	}

	config, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}

	return &Server{
		config:   config,
		provider: provider,
		locks:    newKeyedLocker(),
	}, nil
}

// Server implements the HTTP API returned by NewHandler.
type Server struct {
	config   Config
	provider DNSProvider
	locks    *keyedLocker
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "GET required", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var cleanup bool
	switch r.URL.Path {
	case "/present":
		cleanup = false
	case "/cleanup":
		cleanup = true
	default:
		http.NotFound(w, r)
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}

	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="acme-dns-proxy"`)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	request, err := decodeRequest(w, r, s.config.MaxBodyBytes)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errBodyTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), status)
		return
	}

	challenge, err := s.validateRequest(request)
	if err != nil {
		if errors.Is(err, errDomainNotAllowed) {
			http.Error(w, "Domain not allowed", http.StatusForbidden)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.config.OperationTimeout)
	defer cancel()

	unlock, err := s.locks.acquire(ctx, challenge.fqdn)
	if err != nil {
		http.Error(w, "DNS operation timed out", http.StatusGatewayTimeout)
		return
	}
	defer unlock()

	if err := s.apply(ctx, challenge, cleanup); err != nil {
		log.Printf("dns operation failed: action=%s fqdn=%s: %v", actionName(cleanup), challenge.fqdn, err)
		status := http.StatusBadGateway
		if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
		}
		http.Error(w, "DNS operation failed", status)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

type request struct {
	FQDN  string `json:"fqdn"`
	Value string `json:"value"`
}

type challenge struct {
	fqdn  string
	zone  string
	name  string
	value string
}

var (
	errBodyTooLarge     = errors.New("body too large")
	errDomainNotAllowed = errors.New("domain not allowed")
)

func decodeRequest(w http.ResponseWriter, r *http.Request, maxBytes int64) (request, error) {
	var result request
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&result); err != nil {
		if isMaxBytesError(err) {
			return request{}, errBodyTooLarge
		}
		return request{}, errors.New("Invalid JSON")
	}

	// Reject a second JSON value, including a second object after whitespace.
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if isMaxBytesError(err) {
			return request{}, errBodyTooLarge
		}
		return request{}, errors.New("Invalid JSON")
	}

	return result, nil
}

func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func (s *Server) authorized(r *http.Request) bool {
	username, password, ok := r.BasicAuth()
	if !ok {
		return false
	}

	userMatch := subtle.ConstantTimeCompare([]byte(username), []byte(s.config.Username))
	passwordMatch := subtle.ConstantTimeCompare([]byte(password), []byte(s.config.Password))
	return userMatch == 1 && passwordMatch == 1
}

func (s *Server) validateRequest(input request) (challenge, error) {
	if input.FQDN == "" || input.Value == "" {
		return challenge{}, errors.New("Expected fqdn and DNS-01 value")
	}
	if input.FQDN != strings.TrimSpace(input.FQDN) {
		return challenge{}, errors.New("Invalid fqdn")
	}
	if !valuePattern.MatchString(input.Value) {
		return challenge{}, errors.New("Invalid DNS-01 value")
	}

	fqdn := strings.ToLower(strings.TrimSuffix(input.FQDN, "."))
	if len(fqdn) > 253 || !strings.HasPrefix(fqdn, challengePrefix) {
		return challenge{}, errDomainNotAllowed
	}

	domain := strings.TrimPrefix(fqdn, challengePrefix)
	if !validDomain(domain) {
		return challenge{}, errors.New("Invalid fqdn")
	}
	zone, ok := s.zoneFor(domain)
	if !ok {
		return challenge{}, errDomainNotAllowed
	}

	return challenge{
		fqdn:  fqdn,
		zone:  zone,
		name:  libdns.RelativeName(fqdn+".", zone+"."),
		value: input.Value,
	}, nil
}

func (s *Server) zoneFor(domain string) (string, bool) {
	var best string
	for _, allowed := range s.config.AllowedDomains {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			if len(allowed) > len(best) {
				best = allowed
			}
		}
	}
	return best, best != ""
}

func (s *Server) apply(ctx context.Context, item challenge, cleanup bool) error {
	ttl := s.config.RecordTTL
	if cleanup {
		// libdns defines an empty TTL as "match any TTL" for deletion. This
		// keeps cleanup safe if the provider adjusts the requested TTL.
		ttl = 0
	}
	record := libdns.TXT{
		Name: item.name,
		TTL:  ttl,
		Text: item.value,
	}

	if cleanup {
		_, err := s.provider.DeleteRecords(ctx, item.zone, []libdns.Record{record})
		return err
	}

	existing, err := s.provider.GetRecords(ctx, item.zone)
	if err != nil {
		return err
	}
	if containsTXT(existing, item.name, item.value) {
		return nil
	}

	_, err = s.provider.AppendRecords(ctx, item.zone, []libdns.Record{record})
	return err
}

func containsTXT(records []libdns.Record, name, value string) bool {
	for _, record := range records {
		if record == nil {
			continue
		}
		rr := record.RR()
		if !strings.EqualFold(rr.Type, "TXT") || !strings.EqualFold(rr.Name, name) {
			continue
		}

		text := rr.Data
		if txt, ok := record.(libdns.TXT); ok {
			text = txt.Text
		} else if txt, ok := record.(*libdns.TXT); ok {
			text = txt.Text
		}
		text = strings.Trim(text, `"`)
		if text == value {
			return true
		}
	}
	return false
}

func actionName(cleanup bool) string {
	if cleanup {
		return "cleanup"
	}
	return "present"
}

func normalizeConfig(config Config) (Config, error) {
	if config.Username == "" {
		config.Username = defaultUsername
	}
	if config.Password == "" {
		return Config{}, errors.New("DNS_API_PASSWORD is required")
	}
	if len(config.AllowedDomains) == 0 {
		return Config{}, errors.New("ALLOWED_DOMAINS must contain at least one domain")
	}
	if config.RecordTTL <= 0 {
		config.RecordTTL = defaultRecordTTL
	}
	if config.OperationTimeout <= 0 {
		config.OperationTimeout = defaultOperationTimeout
	}
	if config.MaxBodyBytes <= 0 {
		config.MaxBodyBytes = defaultMaxBodyBytes
	}

	seen := make(map[string]struct{}, len(config.AllowedDomains))
	domains := make([]string, 0, len(config.AllowedDomains))
	for _, domain := range config.AllowedDomains {
		normalized := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if !validDomain(normalized) {
			return Config{}, fmt.Errorf("invalid allowed domain %q", domain)
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		domains = append(domains, normalized)
	}
	config.AllowedDomains = domains
	return config, nil
}

func validDomain(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

type lockEntry struct {
	locked chan struct{}
	refs   int
}

// keyedLocker serializes changes to one DNS name while allowing independent
// challenge names to proceed concurrently. Waiting honors request timeout.
type keyedLocker struct {
	mu      sync.Mutex
	entries map[string]*lockEntry
}

func newKeyedLocker() *keyedLocker {
	return &keyedLocker{entries: make(map[string]*lockEntry)}
}

func (l *keyedLocker) acquire(ctx context.Context, key string) (func(), error) {
	l.mu.Lock()
	entry := l.entries[key]
	if entry == nil {
		entry = &lockEntry{locked: make(chan struct{}, 1)}
		l.entries[key] = entry
	}
	entry.refs++
	l.mu.Unlock()

	select {
	case entry.locked <- struct{}{}:
		return func() {
			<-entry.locked
			l.release(key, entry)
		}, nil
	case <-ctx.Done():
		l.release(key, entry)
		return nil, ctx.Err()
	}
}

func (l *keyedLocker) release(key string, entry *lockEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry.refs--
	if entry.refs == 0 && l.entries[key] == entry {
		delete(l.entries, key)
	}
}
