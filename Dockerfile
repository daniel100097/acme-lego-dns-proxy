FROM golang:1.24-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/acme-dns-proxy ./cmd/acme-dns-proxy

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.source="https://github.com/daniel100097/acme-lego-dns-proxy"

COPY --from=build /out/acme-dns-proxy /acme-dns-proxy
EXPOSE 8053
ENTRYPOINT ["/acme-dns-proxy"]
