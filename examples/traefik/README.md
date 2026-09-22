# Traefik example

This example runs Traefik, the ACME DNS proxy, and a small `whoami` service on
one Compose network. Traefik receives only the proxy's Basic-auth credential;
the DNS provider token stays in `dns-proxy.env`.

From this directory:

```sh
cp .env.example .env
cp dns-proxy.env.example dns-proxy.env
touch acme.json
chmod 600 acme.json
```

Edit both env files. Set `APP_HOST` to a real DNS name that points to this
host, set the same domain or its zone root in `ALLOWED_DOMAINS`, and fill in
the provider credentials. Then start the stack:

```sh
docker compose up -d
docker compose logs -f traefik
```

Open `https://$APP_HOST` after DNS points at the host. Traefik requests the
certificate through the `httpreq` provider and sends `/present` and `/cleanup`
requests to `http://acme-dns-proxy:8053` over the private Compose network.

The example uses the published image
`ghcr.io/daniel100097/acme-lego-dns-proxy:latest`. Set
`ACME_DNS_PROXY_TAG` to a release tag when pinning deployments.
