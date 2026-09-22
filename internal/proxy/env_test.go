package proxy

import "testing"

func lookup(values map[string]string) EnvLookup {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestConfigFromEnv(t *testing.T) {
	config, err := ConfigFromEnv(lookup(map[string]string{
		"DNS_API_PASSWORD":      "secret",
		"ALLOWED_DOMAINS":       "Example.com, nested.example.com,example.com",
		"DNS_RECORD_TTL":        "90",
		"DNS_OPERATION_TIMEOUT": "2s",
		"DNS_MAX_BODY_BYTES":    "2048",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if config.Username != defaultUsername {
		t.Fatalf("username = %q, want %q", config.Username, defaultUsername)
	}
	if config.RecordTTL.Seconds() != 90 || config.OperationTimeout.Seconds() != 2 || config.MaxBodyBytes != 2048 {
		t.Fatalf("parsed limits = ttl %s timeout %s body %d", config.RecordTTL, config.OperationTimeout, config.MaxBodyBytes)
	}
	if len(config.AllowedDomains) != 2 || config.AllowedDomains[0] != "example.com" || config.AllowedDomains[1] != "nested.example.com" {
		t.Fatalf("allowed domains = %#v", config.AllowedDomains)
	}
}

func TestConfigFromEnvRejectsMissingOrInvalidValues(t *testing.T) {
	cases := []map[string]string{
		{},
		{"DNS_API_PASSWORD": "secret"},
		{"DNS_API_PASSWORD": "secret", "ALLOWED_DOMAINS": "*.example.com"},
		{"DNS_API_PASSWORD": "secret", "ALLOWED_DOMAINS": "example.com", "DNS_RECORD_TTL": "0"},
		{"DNS_API_PASSWORD": "secret", "ALLOWED_DOMAINS": "example.com", "DNS_OPERATION_TIMEOUT": "forever"},
		{"DNS_API_PASSWORD": "secret", "ALLOWED_DOMAINS": "example.com", "DNS_MAX_BODY_BYTES": "-1"},
	}
	for _, values := range cases {
		if _, err := ConfigFromEnv(lookup(values)); err == nil {
			t.Fatalf("ConfigFromEnv(%#v) succeeded, want error", values)
		}
	}
}
