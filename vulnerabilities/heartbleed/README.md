Heartbleed (CVE-2014-0160) is a vulnerability in the RFC 6520 TLS Heartbeat extension affecting OpenSSL 1.0.1 through 1.0.1f (and OpenSSL 1.0.2-beta through 1.0.2-beta1). A malformed heartbeat request allows a remote attacker to read up to 64 KiB of server memory per request.

Go's `crypto/tls` does not implement the obsolete Heartbeat extension. This check uses the shared repository framework:

- **`vulnerabilities/tlsprofile`** identifies supported protocol versions (`TLS 1.2 → 1.1 → 1.0`) and cipher suites, short-circuiting immediately with `no` (`ExtensionEnabled: false`) for TLS 1.3-only or SSLv2/SSLv3-only targets.
- **`github.com/jsandas/tls-simulator/ftls`** marshals a valid `ClientHelloMsg` (with SNI omitted for IP literals, `supported_groups`, `ec_point_formats`, and TLS 1.2 `signature_algorithms`).
- **`internal/tlsutil`** appends the RFC 6520 Heartbeat extension (`0x000f`), performs `DialAndStartTLS`, reassembles handshake messages via `HandshakeReader`, and parses the `ServerHello` heartbeat mode explicitly.
- A synchronous, deadline-bounded `tlsutil.ReadTLSRecord` loop sends a framed Heartbeat request (`0x18`, `payload_length=0x4000`, 0-byte payload) and flags `yes` only when the server returns a Heartbeat response (`0x02`) whose payload exceeds the sent request payload (handling both single-record and multi-record responses).

Reference: https://github.com/drwetter/testssl.sh/blob/3.0/utils/heartbleed.bash
