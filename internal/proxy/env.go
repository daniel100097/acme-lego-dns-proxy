package proxy

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// EnvLookup is compatible with os.LookupEnv and makes configuration parsing
// straightforward to test without changing process-global environment.
type EnvLookup func(string) (string, bool)

// ConfigFromEnv loads the proxy settings. Provider credentials are parsed by
// internal/provider and are deliberately kept out of this package.
func ConfigFromEnv(lookup EnvLookup) (Config, error) {
	if lookup == nil {
		return Config{}, fmt.Errorf("environment lookup is required")
	}

	username := envOr(lookup, "DNS_API_USERNAME", defaultUsername)
	password, _ := lookup("DNS_API_PASSWORD")
	allowed := splitDomains(envOr(lookup, "ALLOWED_DOMAINS", ""))

	config := Config{
		Username:         username,
		Password:         password,
		AllowedDomains:   allowed,
		RecordTTL:        defaultRecordTTL,
		OperationTimeout: defaultOperationTimeout,
		MaxBodyBytes:     defaultMaxBodyBytes,
	}

	if raw, ok := lookup("DNS_RECORD_TTL"); ok && strings.TrimSpace(raw) != "" {
		seconds, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || seconds <= 0 {
			return Config{}, fmt.Errorf("DNS_RECORD_TTL must be a positive number of seconds")
		}
		config.RecordTTL = time.Duration(seconds) * time.Second
	}
	if raw, ok := lookup("DNS_OPERATION_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		timeout, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil || timeout <= 0 {
			return Config{}, fmt.Errorf("DNS_OPERATION_TIMEOUT must be a positive duration")
		}
		config.OperationTimeout = timeout
	}
	if raw, ok := lookup("DNS_MAX_BODY_BYTES"); ok && strings.TrimSpace(raw) != "" {
		maxBytes, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || maxBytes <= 0 {
			return Config{}, fmt.Errorf("DNS_MAX_BODY_BYTES must be a positive integer")
		}
		config.MaxBodyBytes = maxBytes
	}

	return normalizeConfig(config)
}

func envOr(lookup EnvLookup, key, fallback string) string {
	if value, ok := lookup(key); ok {
		return value
	}
	return fallback
}

func splitDomains(value string) []string {
	var domains []string
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			domains = append(domains, item)
		}
	}
	return domains
}
