# Integration Tests

These tests validate vulnerability checks against multiple dockerized TLS endpoints:

- `127.0.0.1:443` — nginx 1.30.0 + OpenSSL 3.5.7 (TLS 1.2 + TLS 1.3)
- `127.0.0.1:1443` — nginx 1.30.0 + OpenSSL 3.5.7 (TLS 1.2 only)
- `127.0.0.1:2443` — nginx 1.30.0 + OpenSSL 3.5.7 (TLS 1.0–1.3)
- `127.0.0.1:3443` — nginx 1.2.9 + OpenSSL 1.0.1f (TLS 1.2 only)
- `127.0.0.1:4443` — nginx 1.2.9 + OpenSSL 1.0.1f (TLS 1.0–1.2)
- `127.0.0.1:5443` — nginx 1.2.9 + OpenSSL 1.0.1f (SSLv2/SSLv3/TLS 1.0–1.2)
- `127.0.0.1:25`, `127.0.0.1:587` — Postfix 2.11.0 + OpenSSL 1.0.1f (STARTTLS SMTP, SSLv2–TLS 1.2)

## Test Organization

- `helpers_test.go` — shared endpoint definitions, TCP readiness waits, `assertVuln`, and a `sync.Once`-cached `profileForEndpoint` helper so profile-driven tests build each endpoint's TLS profile once per run.
- `tlsprofile_test.go` — validates `tlsprofile.Build` directly across HTTPS and STARTTLS endpoints.
- `support_checks_test.go` — `RC4`, `BEAST`, `DROWN`, `POODLE (SSL)`, `CRIME`, `FREAK`, and `LOGJAM` via `CheckWithProfile`, plus an end-to-end `RC4.Check` smoke test.
- `poodle_active_test.go`, `ccs_test.go`, `heartbleed_test.go` — profile-gated active probe suites using `CheckWithProfile`.
- `debianweakkey_test.go` — Debian weak-key check via `CheckWithProfile`, end-to-end `Check(host, port)`, and embedded `github.com/jsandas/debian-weakkeys` `FS()` against both known weak/good certificates and live endpoints.
- `ticketbleed_test.go`, `clientreneg_test.go`, `robot_test.go`, `opossum_test.go` — standalone active probe suites.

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

By default, tests use the fixed docker-compose addresses above. Each shared endpoint in `helpers_test.go` can be overridden with `<ENV_PREFIX>_HOST` and `<ENV_PREFIX>_PORT`:

- `TLS_PATCHED_TLS12_TLS13_{HOST,PORT}`
- `TLS_PATCHED_TLS12_ONLY_{HOST,PORT}`
- `TLS_PATCHED_TLS10_PLUS_{HOST,PORT}`
- `TLS_VULN_TLS12_ONLY_{HOST,PORT}`
- `TLS_VULN_TLS10_PLUS_{HOST,PORT}`
- `TLS_VULN_SSLV2_TLS12_{HOST,PORT}`
- `POSTFIX_SMTP_25_{HOST,PORT}`
- `POSTFIX_SUBMISSION_587_{HOST,PORT}`
