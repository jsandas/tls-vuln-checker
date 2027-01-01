# tls-vuln-checker

[![Integration Tests](https://github.com/jsandas/tls-vuln-checker/actions/workflows/integration.yml/badge.svg)](https://github.com/jsandas/tls-vuln-checker/actions/workflows/integration.yml)
[![Code Tests](https://github.com/jsandas/tls-vuln-checker/actions/workflows/code.yml/badge.svg)](https://github.com/jsandas/tls-vuln-checker/actions/workflows/code.yml)
[![Quality Checks](https://github.com/jsandas/tls-vuln-checker/actions/workflows/quality.yml/badge.svg)](https://github.com/jsandas/tls-vuln-checker/actions/workflows/quality.yml)
[![CodeCov](https://codecov.io/gh/jsandas/tls-vuln-checker/graph/badge.svg?token=S2805SVWX4)](https://codecov.io/gh/jsandas/tls-vuln-checker)
[![GoDoc](https://godoc.org/github.com/jsandas/tls-vuln-checker/v2?status.svg)](https://godoc.org/github.com/jsandas/tls-vuln-checker/v2)

A Go module for checking whether a TLS-enabled service is vulnerable to several well-known protocol and implementation flaws. The project provides small, focused checks that can be used by security researchers, operators, and developers to quickly assess servers without building a custom test harness from scratch.

## Purpose

This library is designed to help answer a simple question: is this server likely affected by a known TLS vulnerability? It does that by opening a connection to a target host and port, performing the required handshake or upgrade step, and then sending crafted probes that are specific to the vulnerability being tested.

The implementation is intentionally modular, so each check can be used independently. It also relies on the starttls-go package to handle STARTTLS-style upgrades when the target service requires them.

## Features

- Focused checks for common TLS vulnerabilities
- Structured result objects with clear status values
- Minimal dependencies and straightforward Go API
- Built-in support for timeout-based network checks
- Unit and integration test coverage for both vulnerable and non-vulnerable behavior

## Implemented Vulnerability Checks

### CCS Injection (CVE-2014-0224)

Checks for the OpenSSL CCS Injection vulnerability by initiating a TLS connection, completing the handshake up to the appropriate stage, and sending crafted ChangeCipherSpec messages to see whether the server mishandles the exchange.

### Heartbleed (CVE-2014-0160)

Tests for the Heartbleed vulnerability by probing for TLS heartbeat support and sending a malformed heartbeat request to determine whether the server responds with more data than it should.

### Debian Weak Key (CVE-2008-0166)

Detects weak Debian/OpenSSL RSA key material by hashing a public key's modulus and performing an $O(\log N)$ binary search against the sorted Debian weak-key blacklist files (`blacklist.RSA-{512,1024,2048,4096}`). Non-RSA keys and unsupported RSA key sizes report `no` with a structured `Signal` (`non_rsa_key`, `unsupported_key_size`, `weak_key_match`, `none`).

> **Note**: This check uses blacklist files via `BlacklistFS`, `BlacklistDir`, the `WEAKKEY_PATH` environment variable, or `resources/weakkeys/` (relative to the working directory). Run `make setup-local` to download the blacklist files locally, or pass the opt-in embedded dataset module [`github.com/jsandas/debian-weakkeys`](https://github.com/jsandas/debian-weakkeys) to `BlacklistFS` (see [Embedded Debian Weak-Key Blacklists](#embedded-debian-weak-key-blacklists-optional)).

### RC4 (CVE-2013-2566)

Checks whether the target negotiates any RC4-based TLS cipher suite (including export, ECDH/anon/PSK, and SSLv2 RC4 suites), which indicates exposure to known RC4 cryptographic weaknesses.

### BEAST (Risk Condition) (CVE-2011-3389)

Checks for the protocol/cipher support condition associated with BEAST risk: SSL 3.0 or TLS 1.0 enabled with at least one CBC-mode cipher suite.

NOTE: Primarily a vulnerable-client risk. It requires a vulnerable client and a connection using SSLv3/TLS 1.0 with CBC; server-side mitigation is disabling SSLv3/TLS 1.0 and CBC suites.

### DROWN (Risk Signal) (CVE-2016-0800)

Checks for DROWN exposure by testing SSLv2 support.
The result includes `Signal` with values:
- `sslv2_supported` (reports `Vulnerable = "yes"`)
- `export_cipher_risk` (informational only when SSLv2 is disabled)
- `none`

### POODLE (SSL) (CVE-2014-3566)

Checks for the SSL POODLE risk condition: SSLv3 support with at least one CBC-mode cipher suite.

### CRIME (CVE-2012-4929)

Checks for TLS-level compression support by offering DEFLATE and LZS ahead of Null across both modern AEAD and legacy cipher suites.

NOTE: Primarily a browser/client exploitation risk. Both peers must negotiate TLS compression, and the attacker must also control or induce secret-containing traffic; server-side mitigation is disabling TLS compression.

### FREAK (Risk Signal) (CVE-2015-0204)

Checks for export RSA cipher support signals associated with FREAK-risk configurations.

### LOGJAM (Risk Signal) (CVE-2015-4000)

Checks for export DHE cipher suites and weak finite-field DH group sizes (`<= 1024` bits) extracted from `ServerKeyExchange`.
The result includes `Signal` (`dhe_export`, `weak_dh_512`, `weak_dh_768`, `weak_dh_1024`, `none`) and `DHGroupBits`.

### POODLE (TLS) (CVE-2014-8730)

Derives the TLS 1.0–1.2 session keys after handshake, sends an encrypted application-data record with a valid MAC and corrupted non-final padding bytes, and flags vulnerable when the server accepts it instead of rejecting with a decrypted fatal alert.

### Zombie POODLE (CWE-310)

Derives session keys and sends valid-MAC/invalid-padding and invalid-MAC CBC test vectors on a clean record stream, flagging vulnerable when the server's decrypted rejection behavior for valid-MAC padding errors differs from both invalid-MAC probes.

### GOLDENDOODLE (CWE-310)

Derives session keys and sends invalid-MAC CBC test vectors with valid padding, invalid non-final padding bytes, and invalid padding length, flagging vulnerable when decrypted responses leak padding validity despite an invalid MAC.

### Sleeping POODLE (CWE-310)

Intercepts and re-encrypts the client's TLS `Finished` handshake record with valid-MAC/invalid-padding and invalid-MAC padding test vectors to detect padding acceptance or MAC-vs-padding error side channels on the handshake record.

### Ticketbleed (CVE-2016-9244)

Runs the two-handshake resumption probe: acquires a `NewSessionTicket`, resumes with a 1-byte Session ID, and confirms across two resumption handshakes whether the server echoes a 32-byte Session ID containing non-zero leaked memory bytes.

### Client-Initiated Renegotiation (Active Probe) (CVE-2011-1473)

Completes an initial TLS 1.0–1.2 handshake, derives traffic keys, sends an encrypted renegotiation `ClientHello` (with RFC 5746 `renegotiation_info` when negotiated), and reports whether the server accepts renegotiation along with `SecureRenegotiation` and `RenegotiationMode`.

### ROBOT (Active Probe) (CVE-2017-13099)

Negotiates static RSA key exchange (including RSA-GCM and RSA-CBC-SHA256 suites), sends `ClientKeyExchange` + `ChangeCipherSpec` + dummy `Finished` across valid and malformed PKCS#1 v1.5 vectors (all strictly `< N`), and flags vulnerable on confirmed Bleichenbacher oracle differences. Non-RSA servers report `no`.

### Opossum (Active Probe) (CVE-2025-49812)

Checks for opportunistic TLS upgrade and desynchronization risks (CVE-2025-49812): verifies HTTP `101 Switching Protocols` actually upgrades to TLS (treating implicit TLS ports as `no`), and probes SMTP/IMAP/POP3/FTP STARTTLS ports for pipelined command execution inside TLS.

## Shared TLS Capability Profiler

The project includes a shared profiler at `vulnerabilities/tlsprofile` that probes concurrently with bounded concurrency, context propagation, and unreachable-host error reporting:

- Supported protocol versions (`SSLv2`, `SSLv3`, `TLS 1.0` to `TLS 1.3`)
- Supported cipher suites for `SSLv3` to `TLS 1.2` (plus SSLv2 cipher specs)
- Observed finite-field DH prime bit-lengths from `ServerKeyExchange`
- Server leaf certificate and certificate chain (`LeafCertificate`, `PeerCertificates`, `PublicKey()`)
- TLS compression negotiation with DEFLATE/LZS ordered before Null
- Merged results from both Go-native TLS handshakes and context-aware raw TLS/SSLv2 probing

## Installation

```bash
go get github.com/jsandas/tls-vuln-checker/v2
```

## Usage

All 18 vulnerability checks implement a uniform API contract defined in `github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result`:

- **Status constants:** `result.Vulnerable` (`"yes"`), `result.NotVulnerable` (`"no"`), and `result.Error` (`"error"`).
- **Transport function aliases:** `result.DialFunc` and `result.StartTLSFunc`.
- **Interfaces:** `result.Checker` (`Check`, `CheckContext`, `Status`) and `result.ProfileChecker` (embeds `Checker` plus `CheckWithProfile(ctx, profile)`).

Every check struct provides:

- `Check(host, port string) error` (applies `Timeout`, or the check's default timeout: `15s` for most checks, `20s` for `robot`, `10s` for `opossum`)
- `CheckContext(ctx context.Context, host, port string) error` (validates non-empty `host`/`port`, respects `ctx.Err()`)
- `CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error` (rejects `nil` profiles and invalid/empty `Host`/`Port` for active checks, respects `ctx.Err()`)
- `Status() string` (returns `Vulnerable`)
- `ProfileBuilder tlsprofile.BuilderFunc`, `DialContext result.DialFunc`, `StartTLS result.StartTLSFunc` (omitted only on `opossum`), and `Timeout time.Duration` (all tagged `` `json:"-"` ``)

> **Note on `opossum`:** `opossum.CheckWithProfile` requires a TLS-capable `*tlsprofile.Profile`. For plaintext HTTP endpoints (such as port 80), call `opossum.CheckContext` directly with `ProfileBuilder` left unset (`nil`), since setting `ProfileBuilder` causes `CheckContext` to attempt TLS profiling first.

Check-specific extras and exported constants:

- `ccs.CCSInjection`: probes SSL 3.0–TLS 1.2 for CVE-2014-0224.
- `heartbleed.Heartbleed`: sets `ExtensionEnabled` (JSON tag `extensionEnabled`) across TLS 1.0–1.2; also provides `CheckVersionContext`.
- `debianweakkey.DebianWeakKey`: offline `CheckPublicKey(pub)` and `CheckCertificate(cert)`, plus `BlacklistFS`, `BlacklistDir`, `ErrBlacklistNotFound`, `KeyType`, `KeySize`, and `Signal` (`SignalNone`, `SignalWeakKeyMatch`, `SignalUnsupportedKeySize`, `SignalNonRSAKey`). `CheckContext` only calls `ProfileBuilder` when configured.
- `rc4.RC4`: checks RC4 TLS and SSLv2 suite support.
- `beast.BEAST`: checks SSL 3.0 / TLS 1.0 + CBC risk condition.
- `drown.DROWN`: checks SSLv2 exposure; sets `Signal` (JSON tag `signal,omitempty`) using `SignalNone`, `SignalSSLv2Supported`, or `SignalExportCipherRisk`.
- `poodlessl.POODLESSL`: checks SSLv3 + CBC support.
- `crime.CRIME`: checks TLS compression negotiation.
- `freak.FREAK`: checks export RSA suite support.
- `logjam.LOGJAM`: checks export DHE and weak DH group sizes; sets `DHGroupBits` and `Signal` (`SignalNone`, `SignalDHEExport`, `SignalWeakDH512`, `SignalWeakDH768`, `SignalWeakDH1024`).
- `poodletls.POODLETLS`, `zombiepoodle.ZombiePOODLE`, `goldendoodle.GOLDENDOODLE`, `sleepingpoodle.SleepingPOODLE`: active CBC padding-oracle probes with optional `OracleProbe` injection. `Check` applies a single overall timeout.
- `ticketbleed.Ticketbleed`: two-handshake resumption probe (only calls `ProfileBuilder` when configured).
- `clientreneg.ClientInitiatedRenegotiation`: encrypted renegotiation probe setting `SecureRenegotiation` and `RenegotiationMode` (`ModeNone`, `ModeSecureClientInitiated`, `ModeInsecureClientInitiated`). Only calls `ProfileBuilder` when configured.
- `robot.ROBOT`: RSA PKCS#1 v1.5 Bleichenbacher oracle probe (only calls `ProfileBuilder` when configured).
- `opossum.Opossum`: HTTP TLS-upgrade and raw STARTTLS desync probe (omits `StartTLS`), setting `Protocol` (`ProtocolHTTP`, `ProtocolSMTP`, `ProtocolIMAP`, `ProtocolPOP3`, `ProtocolFTP`, `ProtocolImplicitTLS`) and `Signal` (`SignalNone`, `SignalImplicitTLSOnly`, `SignalHTTPTLSUpgrade`, `SignalSTARTTLSCommandInjection`). Only calls `ProfileBuilder` when configured.

```go
package main

import (
    "context"
    "fmt"
    "time"

    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/beast"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/ccs"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/heartbleed"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/rc4"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func main() {
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()

    profile, err := tlsprofile.Build(ctx, "example.com", "443")
    if err != nil {
        fmt.Println("Profile build failed:", err)
        return
    }

    checks := []struct {
        name    string
        checker result.ProfileChecker
    }{
        {"beast", &beast.BEAST{}},
        {"ccs", &ccs.CCSInjection{}},
        {"debianweakkey", &debianweakkey.DebianWeakKey{}},
        {"heartbleed", &heartbleed.Heartbleed{}},
        {"rc4", &rc4.RC4{}},
    }

    for _, c := range checks {
        if err := c.checker.CheckWithProfile(ctx, profile); err != nil {
            fmt.Printf("%s: %s (%v)\n", c.name, c.checker.Status(), err)
            continue
        }
        switch c.checker.Status() {
        case result.Vulnerable:
            fmt.Printf("%s: vulnerable\n", c.name)
        case result.NotVulnerable:
            fmt.Printf("%s: not vulnerable\n", c.name)
        }
    }
}
```

### Embedded Debian Weak-Key Blacklists (Optional)

The Debian weak-key dataset is intentionally kept out of `tls-vuln-checker`'s `go.mod` so consumers that do not need CVE-2008-0166 checks stay lightweight. To compile the blacklists directly into your binary without shipping files on disk:

```bash
go get github.com/jsandas/debian-weakkeys
```

```go
package main

import (
    "fmt"
    "os"

    weakkeys "github.com/jsandas/debian-weakkeys"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey"
)

func main() {
    weakKeyCheck := &debianweakkey.DebianWeakKey{}
    if os.Getenv("WEAKKEY_PATH") == "" {
        weakKeyCheck.BlacklistFS = weakkeys.FS()
    }

    if err := weakKeyCheck.Check("example.com", "443"); err != nil {
        fmt.Println("Weak key check failed:", err)
        return
    }
    fmt.Printf("Weak key vulnerable? %s (%s)\n", weakKeyCheck.Vulnerable, weakKeyCheck.Signal)
}
```

Checking `os.Getenv("WEAKKEY_PATH") == ""` preserves `WEAKKEY_PATH` as a runtime override since `BlacklistFS` takes precedence over `WEAKKEY_PATH`. `weakkeys.FS()` embeds the packed 10-byte binary records (~11.8 MB) and exposes an `io.ReaderAt`-backed `fs.FS`, so `debianweakkey` performs $O(\log N)$ binary search with no external files or runtime setup required.

## Security Considerations

1. Use these checks responsibly and only against systems you own or are authorized to test.
2. Follow the principle of least privilege when running probes against production services.
3. Always confirm results with additional validation and remediation steps where appropriate.

## Contributing

Contributions are welcome. Please feel free to submit a pull request or open an issue if you have suggestions, bug reports, or improvements.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Acknowledgments

This project builds on the excellent Go ecosystem and on the starttls-go package for the STARTTLS upgrade handling used by several checks.