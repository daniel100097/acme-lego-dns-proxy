<img src="assets/logo.svg" width="64" height="64" alt="ACME DNS proxy logo">

# ACME DNS proxy

Source: <https://github.com/daniel100097/acme-lego-dns-proxy>

This service keeps the DNS provider credentials on one host and gives ACME
clients a separate, narrowly scoped credential. It accepts the request format
used by Lego's `httpreq` DNS provider, so Traefik and other Lego clients can
use it without provider credentials of their own.

The service can only create or remove an ACME DNS-01 TXT record. Every request
must be an authenticated `POST` to `/present` or `/cleanup` with exactly these
two JSON fields:

```json
{"fqdn":"_acme-challenge.app.example.com.","value":"0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"}
```

The name must start with `_acme-challenge.`, and its domain must be one of the
configured `ALLOWED_DOMAINS` entries or a subdomain of one. The value must be a
43-character base64url DNS-01 value. A, AAAA, CNAME, MX, NS, ordinary TXT, and
other record types cannot be requested through this API.

Cloudflare and OVH are implemented through the popular [libdns] provider
packages. The configured provider account may serve several zones; the proxy
chooses the longest matching allowlisted domain as the zone for each request.

[libdns]: https://github.com/libdns

## Configuration

Copy `.env.example` and set the values for the host running the proxy. Keep the
file readable only by the service account (`chmod 600 .env`).

Common settings:

| Variable | Required | Description |
| --- | --- | --- |
| `DNS_PROVIDER` | yes | `cloudflare` or `ovh` |
| `DNS_API_PASSWORD` | yes | Password clients use for HTTP Basic authentication |
| `DNS_API_USERNAME` | no | Basic-auth username; defaults to `traefik` |
| `ACME_DNS_PROXY_TAG` | no | Compose image tag; defaults to `local` in the root example |
| `ALLOWED_DOMAINS` | yes | Comma-separated zone/domain roots, for example `example.com,example.net` |
| `DNS_API_BIND_IP` | no | Host address for the Compose port; defaults to `127.0.0.1` |
| `LISTEN_ADDR` | no | Listen address; defaults to `:8053` |
| `DNS_RECORD_TTL` | no | TXT TTL in seconds; defaults to `120` |
| `DNS_OPERATION_TIMEOUT` | no | Provider operation timeout; defaults to `30s` |
| `DNS_MAX_BODY_BYTES` | no | Request limit; defaults to `4096` |

An entry such as `example.com` permits `example.com` and every descendant,
including `app.example.com` and `deep.app.example.com`. Do not put `*.` in the
allowlist. If both `example.com` and `app.example.com` are listed, a challenge
under `app.example.com` is sent to the latter zone.

### Cloudflare

Set:

```dotenv
DNS_PROVIDER=cloudflare
CLOUDFLARE_API_TOKEN=...
# Optional separate token used only for zone discovery:
# CLOUDFLARE_ZONE_API_TOKEN=...
```

The API token needs `Zone / DNS / Edit` and `Zone / Zone / Read` for every
allowlisted zone. Scope it to only those zones. `CF_API_TOKEN` is accepted as a
compatibility alias for `CLOUDFLARE_API_TOKEN`. A zone ID is not needed; the
Cloudflare adapter discovers each configured zone by name.

### OVH

Set:

```dotenv
DNS_PROVIDER=ovh
OVH_ENDPOINT=ovh-eu
OVH_APPLICATION_KEY=...
OVH_APPLICATION_SECRET=...
OVH_CONSUMER_KEY=...
```

Use `ovh-ca` for an OVH Canada account. The application key should be limited
to the zone record and refresh operations needed by this service.

## Run

With Go 1.24 or newer:

```sh
go run ./cmd/acme-dns-proxy
```

Build a static binary for deployment with:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o acme-dns-proxy ./cmd/acme-dns-proxy
```

Build and run the container directly with:

```sh
docker build -t ghcr.io/daniel100097/acme-lego-dns-proxy:local .
docker run --rm --env-file .env -p 127.0.0.1:8053:8053 \
  ghcr.io/daniel100097/acme-lego-dns-proxy:local
```

The published image is
`ghcr.io/daniel100097/acme-lego-dns-proxy:latest`. The GitHub Actions workflow
builds Linux amd64/arm64 images and publishes `latest` from `main` plus
version/SHA tags from versioned releases.
Make the GHCR package public or run `docker login ghcr.io` with a token that
has `read:packages`. Pin a version tag for a deployment instead of relying on
`latest`.

The included Compose file binds port `8053` to loopback by default. After
copying and editing `.env.example` as `.env`, start it with:

```sh
docker compose up -d --build
```

Set `DNS_API_BIND_IP` to an internal interface address when clients on another
host need to reach the proxy. Do not publish this port to the public Internet.
The proxy speaks HTTP; use a private network or put an HTTPS reverse proxy in
front of it before sending credentials across an untrusted network.

The root Compose file builds the local source and tags it as `:local` by
default. To use the published image instead, set `ACME_DNS_PROXY_TAG=latest`
and run `docker compose pull` before `docker compose up -d`.

The unauthenticated `GET /healthz` endpoint returns `204`. The DNS endpoints
return `204` on success, `401` for bad credentials, `403` for a domain outside
the allowlist, `400` for a malformed request, and `502` when the provider
operation fails.

For Lego-based clients such as Traefik, point the `httpreq` provider at the
proxy and give the client credential only:

```dotenv
HTTPREQ_ENDPOINT=http://dns-proxy:8053
HTTPREQ_USERNAME=traefik
HTTPREQ_PASSWORD=<DNS_API_PASSWORD>
```

Leave `HTTPREQ_MODE` unset. Its default `fqdn`/`value` mode is the request
format enforced by this service. The client never receives
`CLOUDFLARE_API_TOKEN` or the OVH keys.

See [`examples/traefik`](./examples/traefik/) for a complete Compose example
with Traefik, the proxy, and a sample `whoami` router. Provider credentials
remain in a proxy-only env file while Traefik receives only `HTTPREQ_*` values.

## Development

Run the tests and static checks with:

```sh
go test ./...
go vet ./...
```

The tests use an in-memory provider and never contact a DNS API.
