# tls-vuln-checker

[![Integration Tests](https://github.com/jsandas/tls-vuln-checker/actions/workflows/integration.yml/badge.svg)](https://github.com/jsandas/tls-vuln-checker/actions/workflows/integration.yml)
[![Code Tests](https://github.com/jsandas/tls-vuln-checker/actions/workflows/code.yml/badge.svg)](https://github.com/jsandas/tls-vuln-checker/actions/workflows/code.yml)
[![Quality Checks](https://github.com/jsandas/tls-vuln-checker/actions/workflows/quality.yml/badge.svg)](https://github.com/jsandas/tls-vuln-checker/actions/workflows/quality.yml)
[![CodeCov](https://codecov.io/gh/jsandas/tls-vuln-checker/graph/badge.svg?token=S2805SVWX4)](https://codecov.io/gh/jsandas/tls-vuln-checker)
[![GoDoc](https://godoc.org/github.com/jsandas/tls-vuln-checker?status.svg)](https://godoc.org/github.com/jsandas/tls-vuln-checker)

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

### CCS Injection

Checks for the OpenSSL CCS Injection vulnerability (CVE-2014-0224) by initiating a TLS connection, completing the handshake up to the appropriate stage, and sending crafted ChangeCipherSpec messages to see whether the server mishandles the exchange.

### Heartbleed

Tests for the Heartbleed vulnerability (CVE-2014-0160) by probing for TLS heartbeat support and sending a malformed heartbeat request to determine whether the server responds with more data than it should.

### Debian Weak Key

Detects weak Debian/OpenSSL key material (CVE-2008-0166) by comparing a certificate modulus against known weak-key blacklists for common RSA key sizes.

> **Note**: This check requires blacklist files to be present at `resources/weakkeys/` (relative to the working directory) or at the path specified by the `WEAKKEY_PATH` environment variable. Run `make setup-local` to download the blacklist files before using this check.

### RC4

Checks whether the target negotiates any RC4-based TLS cipher suites, which indicates exposure to known RC4 cryptographic weaknesses.

### BEAST (Risk Condition)

Checks for the protocol/cipher support condition associated with BEAST risk: TLS 1.0 enabled with at least one CBC-mode cipher suite.

### DROWN (Risk Signal)

Checks for DROWN exposure signals by testing SSLv2 support and SSLv2-export style cipher support.
The result includes `Signal` with values:
- `sslv2_supported`
- `export_cipher_risk`
- `none`

### POODLE (SSL)

Checks for the SSL POODLE risk condition: SSLv3 support with at least one CBC-mode cipher suite.

### CRIME

Checks for TLS-level compression support by probing whether the server negotiates non-null compression.

### FREAK (Risk Signal)

Checks for export RSA cipher support signals associated with FREAK-risk configurations.

### LOGJAM (Risk Signal)

Checks for export DHE cipher support signals associated with LOGJAM-risk configurations.

### POODLE (TLS) (CVE-2014-8730)

Derives the TLS 1.0–1.2 session keys after handshake, sends an encrypted application-data record with a valid MAC and corrupted non-final padding bytes, and flags vulnerable when the server accepts it instead of rejecting with a decrypted fatal alert.

### Zombie POODLE

Derives session keys and sends valid-MAC/invalid-padding and invalid-MAC CBC test vectors on a clean record stream, flagging vulnerable when the server's decrypted rejection behavior for valid-MAC padding errors differs from both invalid-MAC probes.

### GOLDENDOODLE

Derives session keys and sends invalid-MAC CBC test vectors with valid padding, invalid non-final padding bytes, and invalid padding length, flagging vulnerable when decrypted responses leak padding validity despite an invalid MAC.

### Sleeping POODLE

Intercepts and re-encrypts the client's TLS `Finished` handshake record with valid-MAC/invalid-padding and invalid-MAC padding test vectors to detect padding acceptance or MAC-vs-padding error side channels on the handshake record.

### Ticketbleed

Performs an active ServerHello inspection and flags vulnerable behavior when the `session_ticket` extension carries unexpected non-empty extension data.

### Client-Initiated Renegotiation (Active Probe)

Performs a best-effort active probe by sending a second ClientHello on the same connection and checking whether the server responds with another ServerHello.

### ROBOT (Active Probe)

Performs an active RSA-key-exchange probe and compares immediate server behavior for valid versus malformed encrypted pre-master secrets to detect oracle-style response differences.

### Opossum (Active Probe)

Performs an HTTP protocol probe and flags endpoints that accept `Upgrade: TLS/*` with `101 Switching Protocols`, which indicates risky TLS-upgrade behavior associated with CVE-2025-49812 conditions.

## Shared TLS Capability Profiler

The project now includes an initial shared profiler at `vulnerabilities/tlsprofile` that probes:

- Supported TLS protocol versions (`TLS 1.0` to `TLS 1.3`)
- Supported TLS cipher suites for `TLS 1.0` to `TLS 1.2`
- Merged results from two probe sources:
  - Go-native TLS handshakes
  - `tls-simulator` ClientHello/ServerHello probing for legacy suite signals

This profiler is intended as the foundation for future vulnerability checks that are primarily based on protocol and cipher support signals.

## Installation

```bash
go get github.com/jsandas/tls-vuln-checker
```

## Usage

Each vulnerability check is exposed as a small Go type with a `Check` method.

Current APIs:

- `ccs.CCSInjection.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error`.
- `heartbleed.Heartbleed.Check(host, port, tlsVers)` sets `Vulnerable` and `ExtensionEnabled`.
- `debianweakkey.DebianWeakKey.Check(keysize, modulus)` sets `Vulnerable` to `yes`, `no`, `error`, or `uncommonKey` for unsupported key sizes.
- `rc4.RC4.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on RC4 suite support.
- `beast.BEAST.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` for the TLS 1.0 + CBC risk condition.
- `drown.DROWN.Check(host, port)` sets `Vulnerable` and `Signal` (`sslv2_supported`, `export_cipher_risk`, `none`) based on SSLv2 and export-cipher signals.
- `poodlessl.POODLESSL.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on SSLv3 + CBC support.
- `crime.CRIME.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on TLS compression negotiation.
- `freak.FREAK.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on export RSA suite support.
- `logjam.LOGJAM.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on export DHE suite support.
- `poodletls.POODLETLS.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active POODLE-TLS (CVE-2014-8730) probe (also provides `CheckContext` and `CheckWithProfile`).
- `zombiepoodle.ZombiePOODLE.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active Zombie POODLE CBC oracle probe (also provides `CheckContext` and `CheckWithProfile`).
- `goldendoodle.GOLDENDOODLE.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active GOLDENDOODLE CBC oracle probe (also provides `CheckContext` and `CheckWithProfile`).
- `sleepingpoodle.SleepingPOODLE.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active Sleeping POODLE `Finished`-record oracle probe (also provides `CheckContext` and `CheckWithProfile`).
- `ticketbleed.Ticketbleed.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on active SessionTicket extension inspection.
- `clientreneg.ClientInitiatedRenegotiation.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` using an active second-ClientHello probe.
- `robot.ROBOT.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on valid-vs-invalid RSA pre-master probe behavior.
- `opossum.Opossum.Check(host, port)` sets `Vulnerable` to `yes`, `no`, or `error` based on active HTTP TLS-upgrade acceptance probing.

```go
package main

import (
    "fmt"

    "github.com/jsandas/tls-vuln-checker/vulnerabilities/ccs"
    "github.com/jsandas/tls-vuln-checker/vulnerabilities/heartbleed"
    "github.com/jsandas/tls-vuln-checker/vulnerabilities/debianweakkey"
)

func main() {
    ccsCheck := &ccs.CCSInjection{}
    if err := ccsCheck.Check("example.com", "443"); err != nil {
        fmt.Println("CCS check failed:", err)
    } else {
        fmt.Printf("CCS vulnerable? %s\n", ccsCheck.Vulnerable)
    }

    hbCheck := &heartbleed.Heartbleed{}
    if err := hbCheck.Check("example.com", "443", 771); err != nil {
        fmt.Println("Heartbleed check failed:", err)
    } else {
        fmt.Printf("Heartbleed vulnerable? %s\n", hbCheck.Vulnerable)
        fmt.Printf("Heartbeat extension enabled? %v\n", hbCheck.ExtensionEnabled)
    }

    weakKeyCheck := &debianweakkey.DebianWeakKey{}
    if err := weakKeyCheck.Check(2048, "<certificate-modulus>"); err != nil {
        fmt.Println("Weak key check failed:", err)
    } else {
        fmt.Printf("Weak key vulnerable? %s\n", weakKeyCheck.Vulnerable)
    }
}
```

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