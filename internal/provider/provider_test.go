package provider

import (
	"testing"

	"github.com/libdns/cloudflare"
	"github.com/libdns/ovh"
)

func env(values map[string]string) EnvLookup {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func TestNewFromEnvCloudflare(t *testing.T) {
	result, err := NewFromEnv(env(map[string]string{
		"DNS_PROVIDER":              "cloudflare",
		"CLOUDFLARE_API_TOKEN":      "dns-token",
		"CLOUDFLARE_ZONE_API_TOKEN": "zone-token",
	}))
	if err != nil {
		t.Fatal(err)
	}
	provider, ok := result.(*cloudflare.Provider)
	if !ok {
		t.Fatalf("provider type = %T, want *cloudflare.Provider", result)
	}
	if provider.APIToken != "dns-token" || provider.ZoneToken != "zone-token" {
		t.Fatalf("provider tokens = %q/%q", provider.APIToken, provider.ZoneToken)
	}
}

func TestNewFromEnvCloudflareLegacyTokenAlias(t *testing.T) {
	result, err := NewFromEnv(env(map[string]string{
		"DNS_PROVIDER": "CLOUDFLARE",
		"CF_API_TOKEN": "dns-token",
	}))
	if err != nil {
		t.Fatal(err)
	}
	provider := result.(*cloudflare.Provider)
	if provider.APIToken != "dns-token" {
		t.Fatalf("API token = %q, want dns-token", provider.APIToken)
	}
}

func TestNewFromEnvOVH(t *testing.T) {
	result, err := NewFromEnv(env(map[string]string{
		"DNS_PROVIDER":           "ovh",
		"OVH_ENDPOINT":           "ovh-ca",
		"OVH_APPLICATION_KEY":    "application",
		"OVH_APPLICATION_SECRET": "secret",
		"OVH_CONSUMER_KEY":       "consumer",
	}))
	if err != nil {
		t.Fatal(err)
	}
	provider, ok := result.(*ovh.Provider)
	if !ok {
		t.Fatalf("provider type = %T, want *ovh.Provider", result)
	}
	if provider.Endpoint != "ovh-ca" || provider.ApplicationKey != "application" || provider.ApplicationSecret != "secret" || provider.ConsumerKey != "consumer" {
		t.Fatalf("provider configuration = %#v", provider)
	}
}

func TestNewFromEnvRejectsUnsupportedOrIncompleteProvider(t *testing.T) {
	cases := []map[string]string{
		{},
		{"DNS_PROVIDER": "route53"},
		{"DNS_PROVIDER": "cloudflare"},
		{"DNS_PROVIDER": "ovh", "OVH_APPLICATION_KEY": "key"},
	}
	for _, values := range cases {
		if _, err := NewFromEnv(env(values)); err == nil {
			t.Fatalf("NewFromEnv(%#v) succeeded, want error", values)
		}
	}
}
