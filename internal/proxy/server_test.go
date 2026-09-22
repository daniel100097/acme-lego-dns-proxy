package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

const testValue = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"

type fakeProvider struct {
	mu      sync.Mutex
	records map[string][]libdns.Record
	gets    int
	appends int
	deletes int
}

func newFakeProvider() *fakeProvider {
	return &fakeProvider{records: make(map[string][]libdns.Record)}
}

func (f *fakeProvider) GetRecords(_ context.Context, zone string) ([]libdns.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	return append([]libdns.Record(nil), f.records[zone]...), nil
}

func (f *fakeProvider) AppendRecords(_ context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appends++
	f.records[zone] = append(f.records[zone], records...)
	return records, nil
}

func (f *fakeProvider) DeleteRecords(_ context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deletes++
	var deleted []libdns.Record
	remaining := f.records[zone][:0]
	for _, current := range f.records[zone] {
		matched := false
		for _, requested := range records {
			if sameRecord(current, requested) {
				matched = true
				break
			}
		}
		if matched {
			deleted = append(deleted, current)
		} else {
			remaining = append(remaining, current)
		}
	}
	f.records[zone] = remaining
	return deleted, nil
}

func sameRecord(a, b libdns.Record) bool {
	aa, bb := a.RR(), b.RR()
	return aa.Name == bb.Name && aa.Type == bb.Type && aa.Data == bb.Data
}

func testHandler(t *testing.T, provider *fakeProvider) http.Handler {
	t.Helper()
	handler, err := NewHandler(Config{
		Username:       "client",
		Password:       "secret",
		AllowedDomains: []string{"example.com", "nested.example.com"},
		RecordTTL:      120 * time.Second,
	}, provider)
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func doRequest(t *testing.T, handler http.Handler, method, path string, body any, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	var payload string
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		payload = string(encoded)
	}
	req := httptest.NewRequest(method, path, strings.NewReader(payload))
	if username != "" {
		req.SetBasicAuth(username, password)
	}
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response
}

func TestPresentIsAuthenticatedAllowlistedAndIdempotent(t *testing.T) {
	provider := newFakeProvider()
	handler := testHandler(t, provider)
	body := map[string]string{
		"fqdn":  "_acme-challenge.www.example.com.",
		"value": testValue,
	}

	response := doRequest(t, handler, http.MethodPost, "/present", body, "client", "secret")
	if response.Code != http.StatusNoContent {
		t.Fatalf("first present status = %d, want %d (%s)", response.Code, http.StatusNoContent, response.Body.String())
	}
	response = doRequest(t, handler, http.MethodPost, "/present", body, "client", "secret")
	if response.Code != http.StatusNoContent {
		t.Fatalf("second present status = %d, want %d", response.Code, http.StatusNoContent)
	}

	provider.mu.Lock()
	if provider.appends != 1 {
		t.Errorf("append calls = %d, want 1", provider.appends)
	}
	if got := len(provider.records["example.com"]); got != 1 {
		t.Errorf("records in example.com = %d, want 1", got)
	}
	record := provider.records["example.com"][0].RR()
	provider.mu.Unlock()
	if record.Name != "_acme-challenge.www" || record.Type != "TXT" || record.Data != testValue {
		t.Fatalf("stored record = %#v, want relative TXT challenge", record)
	}

	response = doRequest(t, handler, http.MethodPost, "/cleanup", body, "client", "secret")
	if response.Code != http.StatusNoContent {
		t.Fatalf("cleanup status = %d, want %d", response.Code, http.StatusNoContent)
	}
	provider.mu.Lock()
	deletes, remaining := provider.deletes, len(provider.records["example.com"])
	provider.mu.Unlock()
	if deletes != 1 || remaining != 0 {
		t.Fatalf("cleanup calls/remaining = %d/%d, want 1/0", deletes, remaining)
	}
}

func TestLongestAllowedDomainSelectsZone(t *testing.T) {
	provider := newFakeProvider()
	handler := testHandler(t, provider)
	body := map[string]string{
		"fqdn":  "_acme-challenge.api.nested.example.com",
		"value": testValue,
	}
	response := doRequest(t, handler, http.MethodPost, "/present", body, "client", "secret")
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if len(provider.records["nested.example.com"]) != 1 {
		t.Fatalf("nested zone records = %d, want 1", len(provider.records["nested.example.com"]))
	}
	if len(provider.records["example.com"]) != 0 {
		t.Fatalf("parent zone records = %d, want 0", len(provider.records["example.com"]))
	}
	if got := provider.records["nested.example.com"][0].RR().Name; got != "_acme-challenge.api" {
		t.Fatalf("relative record name = %q, want %q", got, "_acme-challenge.api")
	}
}

func TestRejectsAuthenticationAndRecordScope(t *testing.T) {
	provider := newFakeProvider()
	handler := testHandler(t, provider)
	valid := map[string]string{"fqdn": "_acme-challenge.example.com", "value": testValue}

	cases := []struct {
		name     string
		path     string
		body     any
		user     string
		password string
		want     int
	}{
		{name: "no auth", path: "/present", body: valid, want: http.StatusUnauthorized},
		{name: "wrong password", path: "/present", body: valid, user: "client", password: "wrong", want: http.StatusUnauthorized},
		{name: "wrong path", path: "/set", body: valid, user: "client", password: "secret", want: http.StatusNotFound},
		{name: "wrong method", path: "/present", body: valid, user: "client", password: "secret", want: http.StatusMethodNotAllowed},
		{name: "ordinary TXT", path: "/present", body: map[string]string{"fqdn": "example.com", "value": testValue}, user: "client", password: "secret", want: http.StatusForbidden},
		{name: "other domain", path: "/present", body: map[string]string{"fqdn": "_acme-challenge.example.net", "value": testValue}, user: "client", password: "secret", want: http.StatusForbidden},
		{name: "bad value", path: "/present", body: map[string]string{"fqdn": "_acme-challenge.example.com", "value": "short"}, user: "client", password: "secret", want: http.StatusBadRequest},
		{name: "extra field", path: "/present", body: map[string]string{"fqdn": "_acme-challenge.example.com", "value": testValue, "type": "A"}, user: "client", password: "secret", want: http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodPost
			if tc.name == "wrong method" {
				method = http.MethodGet
			}
			response := doRequest(t, handler, method, tc.path, tc.body, tc.user, tc.password)
			if response.Code != tc.want {
				t.Fatalf("status = %d, want %d (%s)", response.Code, tc.want, response.Body.String())
			}
		})
	}

	provider.mu.Lock()
	defer provider.mu.Unlock()
	if provider.gets != 0 || provider.appends != 0 || provider.deletes != 0 {
		t.Fatalf("provider calls = get %d append %d delete %d, want no calls", provider.gets, provider.appends, provider.deletes)
	}
}

func TestHealthzDoesNotRequireProviderOrCredentials(t *testing.T) {
	provider := newFakeProvider()
	handler := testHandler(t, provider)
	response := doRequest(t, handler, http.MethodGet, "/healthz", nil, "", "")
	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
}
