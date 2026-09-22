// Package provider creates the supported libdns provider from environment
// variables. It is intentionally the only package that reads DNS credentials.
package provider

import (
	"errors"
	"fmt"
	"strings"

	"github.com/daniel100097/acme-lego-dns-proxy/internal/proxy"
	"github.com/libdns/cloudflare"
	"github.com/libdns/ovh"
)

// EnvLookup is compatible with os.LookupEnv.
type EnvLookup func(string) (string, bool)

// NewFromEnv creates a Cloudflare or OVH provider. The returned provider keeps
// credentials in memory inside the service and never receives client request
// data other than the validated record operation.
func NewFromEnv(lookup EnvLookup) (proxy.DNSProvider, error) {
	if lookup == nil {
		return nil, errors.New("environment lookup is required")
	}

	name := strings.ToLower(strings.TrimSpace(envOr(lookup, "DNS_PROVIDER", "")))
	switch name {
	case "cloudflare":
		apiToken, ok := firstEnv(lookup, "CLOUDFLARE_API_TOKEN", "CF_API_TOKEN")
		if !ok {
			return nil, errors.New("CLOUDFLARE_API_TOKEN is required for Cloudflare")
		}
		return &cloudflare.Provider{
			APIToken:  apiToken,
			ZoneToken: strings.TrimSpace(envOr(lookup, "CLOUDFLARE_ZONE_API_TOKEN", "")),
		}, nil

	case "ovh":
		applicationKey, okKey := lookup("OVH_APPLICATION_KEY")
		applicationSecret, okSecret := lookup("OVH_APPLICATION_SECRET")
		consumerKey, okConsumer := lookup("OVH_CONSUMER_KEY")
		if !okKey || strings.TrimSpace(applicationKey) == "" {
			return nil, errors.New("OVH_APPLICATION_KEY is required for OVH")
		}
		if !okSecret || strings.TrimSpace(applicationSecret) == "" {
			return nil, errors.New("OVH_APPLICATION_SECRET is required for OVH")
		}
		if !okConsumer || strings.TrimSpace(consumerKey) == "" {
			return nil, errors.New("OVH_CONSUMER_KEY is required for OVH")
		}
		endpoint := strings.TrimSpace(envOr(lookup, "OVH_ENDPOINT", "ovh-eu"))
		if endpoint == "" {
			endpoint = "ovh-eu"
		}
		return &ovh.Provider{
			Endpoint:          endpoint,
			ApplicationKey:    applicationKey,
			ApplicationSecret: applicationSecret,
			ConsumerKey:       consumerKey,
		}, nil

	case "":
		return nil, errors.New("DNS_PROVIDER must be cloudflare or ovh")
	default:
		return nil, fmt.Errorf("unsupported DNS_PROVIDER %q", name)
	}
}

func envOr(lookup EnvLookup, key, fallback string) string {
	if value, ok := lookup(key); ok {
		return value
	}
	return fallback
}

func firstEnv(lookup EnvLookup, keys ...string) (string, bool) {
	for _, key := range keys {
		if value, ok := lookup(key); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}
