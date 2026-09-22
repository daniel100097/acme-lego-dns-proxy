package main

import (
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/daniel100097/acme-lego-dns-proxy/internal/provider"
	"github.com/daniel100097/acme-lego-dns-proxy/internal/proxy"
)

func main() {
	config, err := proxy.ConfigFromEnv(os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}

	dnsProvider, err := provider.NewFromEnv(os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}

	handler, err := proxy.NewHandler(config, dnsProvider)
	if err != nil {
		log.Fatal(err)
	}

	address := envOr("LISTEN_ADDR", ":8053")
	server := &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       40 * time.Second,
		WriteTimeout:      40 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}

	log.Printf("acme DNS proxy listening on %s (provider=%s)", address, envOr("DNS_PROVIDER", ""))
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func envOr(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}
