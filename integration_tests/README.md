# Integration Tests

These tests validate vulnerability checks against multiple dockerized TLS endpoints:

- `127.0.0.1:443` — nginx 1.30.0 + OpenSSL 3.5.7 (TLS 1.2 + TLS 1.3)
- `127.0.0.1:1443` — nginx 1.30.0 + OpenSSL 3.5.7 (TLS 1.2 only)
- `127.0.0.1:2443` — nginx 1.30.0 + OpenSSL 3.5.7 (TLS 1.0–1.3)
- `127.0.0.1:3443` — nginx 1.2.9 + OpenSSL 1.0.1f (TLS 1.2 only)
- `127.0.0.1:4443` — nginx 1.2.9 + OpenSSL 1.0.1f (TLS 1.0–1.2)
- `127.0.0.1:5443` — nginx 1.2.9 + OpenSSL 1.0.1f (SSLv2/SSLv3/TLS 1.0–1.2)
- `127.0.0.1:25`, `127.0.0.1:587` — Postfix 2.11.0 + OpenSSL 1.0.1f (STARTTLS SMTP, SSLv2–TLS 1.2)

Covered checks include:

- Heartbleed
- CCS Injection
- Support-driven checks: RC4, BEAST, DROWN, FREAK, LOGJAM, POODLE (SSL), CRIME
- Active checks: POODLE (TLS), Zombie POODLE, GOLDENDOODLE, Sleeping POODLE, Ticketbleed, Client-Initiated Renegotiation, ROBOT, Opossum

## Run

From repository root:

```bash
make integration-up
make test-integration
make integration-down
```

Or directly from `integration_tests/`:

```bash
docker compose up -d
go test -v -tags=integration ./...
docker compose down
```

## Environment Overrides

By default, tests use the fixed docker-compose addresses above.
