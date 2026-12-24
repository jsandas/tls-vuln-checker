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

Each vulnerability check is exposed as a small Go type with a `Check` method. All 18 checks use a uniform `Vulnerable` result contract (`yes`, `no`, or `error`).

Current APIs:

- `ccs.CCSInjection.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` across SSL 3.0–TLS 1.2 (also provides `CheckContext` and `CheckWithProfile`).
- `heartbleed.Heartbleed.Check(host, port)` sets `Vulnerable` (`yes`, `no`, or `error`) and `ExtensionEnabled` across TLS 1.0–1.2 (also provides `CheckContext`, `CheckWithProfile`, and `CheckVersionContext`).
- `debianweakkey.DebianWeakKey.CheckPublicKey(pub)` and `CheckCertificate(cert)` perform offline weak-key checks without network access, setting `Vulnerable` (`yes`, `no`, or `error`), `Signal`, `KeyType`, and `KeySize`. Also provides `CheckWithProfile(profile)` (reusing the profile's captured leaf certificate) and lightweight 1-RTT `Check(host, port)` / `CheckContext(ctx, host, port)` (with raw SSLv3 fallback). Supports injectable `BlacklistFS` (`fs.FS`), `BlacklistDir`, or `WEAKKEY_PATH`.
- `rc4.RC4.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on RC4 TLS/SSLv2 suite support (also provides `CheckContext` and `CheckWithProfile`).
- `beast.BEAST.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` for the SSL 3.0 / TLS 1.0 + CBC risk condition (also provides `CheckContext` and `CheckWithProfile`).
- `drown.DROWN.Check(host, port)` sets `Vulnerable` and `Signal` (`sslv2_supported`, `export_cipher_risk`, `none`) based on SSLv2 exposure (also provides `CheckContext` and `CheckWithProfile`).
- `poodlessl.POODLESSL.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on SSLv3 + CBC support (also provides `CheckContext` and `CheckWithProfile`).
- `crime.CRIME.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on TLS compression negotiation (also provides `CheckContext` and `CheckWithProfile`).
- `freak.FREAK.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on export RSA suite support (also provides `CheckContext` and `CheckWithProfile`).
- `logjam.LOGJAM.Check(host, port)` sets `Vulnerable`, `Signal`, and `DHGroupBits` based on export DHE and weak DH group sizes (also provides `CheckContext` and `CheckWithProfile`).
- `poodletls.POODLETLS.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active POODLE-TLS (CVE-2014-8730) probe (also provides `CheckContext` and `CheckWithProfile`).
- `zombiepoodle.ZombiePOODLE.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active Zombie POODLE CBC oracle probe (also provides `CheckContext` and `CheckWithProfile`).
- `goldendoodle.GOLDENDOODLE.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active GOLDENDOODLE CBC oracle probe (also provides `CheckContext` and `CheckWithProfile`).
- `sleepingpoodle.SleepingPOODLE.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active Sleeping POODLE `Finished`-record oracle probe (also provides `CheckContext` and `CheckWithProfile`).
- `ticketbleed.Ticketbleed.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using the two-handshake Ticketbleed resumption probe (also provides `CheckContext`).
- `clientreneg.ClientInitiatedRenegotiation.Check(host, port)` sets `Vulnerable`, `SecureRenegotiation`, and `RenegotiationMode` using an encrypted renegotiation probe (also provides `CheckContext`).
- `robot.ROBOT.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on confirmed RSA PKCS#1 v1.5 Bleichenbacher oracle differences (also provides `CheckContext`).
- `opossum.Opossum.Check(host, port)` sets `Vulnerable`, `Protocol`, and `Signal` based on HTTP TLS-upgrade and STARTTLS desync probing (also provides `CheckContext`).

```go
package main

import (
    "fmt"

    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/ccs"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey"
    "github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/heartbleed"
)

func main() {
    ccsCheck := &ccs.CCSInjection{}
    if err := ccsCheck.Check("example.com", "443"); err != nil {
        fmt.Println("CCS check failed:", err)
    } else {
        fmt.Printf("CCS vulnerable? %s\n", ccsCheck.Vulnerable)
    }

    hbCheck := &heartbleed.Heartbleed{}
    if err := hbCheck.Check("example.com", "443"); err != nil {
        fmt.Println("Heartbleed check failed:", err)
    } else {
        fmt.Printf("Heartbleed vulnerable? %s\n", hbCheck.Vulnerable)
        fmt.Printf("Heartbeat extension enabled? %v\n", hbCheck.ExtensionEnabled)
    }

    weakKeyCheck := &debianweakkey.DebianWeakKey{}
    if err := weakKeyCheck.Check("example.com", "443"); err != nil {
        fmt.Println("Weak key check failed:", err)
    } else {
        fmt.Printf("Weak key vulnerable? %s (%s)\n", weakKeyCheck.Vulnerable, weakKeyCheck.Signal)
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