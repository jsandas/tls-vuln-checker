# Code Review Findings (`feat/tls-profiler-support-checks` vs `main`)

Review scope: 49 files / 8,374 insertions covering the shared TLS capability profiler (`vulnerabilities/tlsprofile`), 15 new vulnerability checks, integration tests, and build/lint configuration.

## Executive Summary

**Most of the active vulnerability checks and several support-based checks do not accurately test for their target vulnerabilities.** In particular:

- All four TLS POODLE-family checks (`poodletls`, `zombiepoodle`, `goldendoodle`, `sleepingpoodle`) share an identical broken probe that parses **encrypted alert bytes (random IV/ciphertext)** as plaintext alert codes, causing a ~99.998% false-positive rate against patched servers—including OpenSSL 3.5.7 in the integration tests.
- `ticketbleed`, `clientreneg`, and `logjam` have ~100% false-negative rates due to testing the wrong protocol mechanism or checking cipher suites the profiler never probes.
- `robot` and `opossum` have major protocol-flow flaws that cause false negatives or errors against real servers.
- On the Go side, the branch has heavy copy-paste duplication across packages, a severe 5-second timeout vs. sequential probing mismatch in `tlsprofile`, silent error swallowing on unreachable hosts, missing `context.Context` propagation, a `panic` in library code, and a weakened `.golangci.yml` that no longer matches `AGENTS.md`.

## Summary Scorecard

| Check | Verdict | Primary Accuracy Issue |
| --- | --- | --- |
| `poodletls` / `zombiepoodle` / `goldendoodle` / `sleepingpoodle` | **Broken (FP)** | Parses encrypted alert bytes (random IV) as plaintext alerts (~99.998% FP on patched servers); un-drained HTTP/1.0 response; all 4 are identical wrappers |
| `ticketbleed` | **Broken (FN)** | Checks `ServerHello` `session_ticket` extension length instead of 1-byte Session ID resumption leak |
| `clientreneg` | **Broken (FN)** | Sends second plaintext `ClientHello` before handshake #1 completes |
| `logjam` | **Broken (FN)** | Checks `DHE_EXPORT` suites that `tlsprofile` never probes; ignores weak DH group sizes |
| `robot` | **Broken (FN/Err)** | Never sends `CCS`/`Finished`; only 1 invalid ciphertext (and `c >= N` possible); no SNI/RSA-GCM; errors on non-RSA servers |
| `opossum` | **Inaccurate** | Errors on non-nginx HTTPS ports; only checks HTTP `101` header without TLS upgrade/desync/STARTTLS validation |
| `drown` | **Partially accurate** | SSLv2 probe is reasonable, but flags TLS `RSA_EXPORT` (FREAK) as DROWN vulnerable |
| `crime` | **Partially accurate** | Errors on modern AEAD-only TLS 1.2 servers; puts Null compression before DEFLATE (FN on client-preference servers) |
| `freak` | **Mostly accurate** | Missing `0x0006` in `tlsprofile`; inherits profiler timeout & unreachable-host `"no"` bugs |
| `beast` | **Mostly accurate** | Misses SSLv3 + CBC and unnamed Go legacy CBC suites (`0x0008`, `0x0009`, `0xC012`); inherits profiler bugs |
| `rc4` | **Mostly accurate** | Misses RC4 export suites (`0x0003`, `0x0060`, `0x0064`) and other RC4 variants; inherits profiler bugs |
| `poodlessl` | **Mostly accurate** | Misses DHE-CBC and `0xC012`; SSLv3 probe sends TLS 1.2 record version/extensions; inherits profiler bugs |

---

## Part 1: Vulnerability Detection Accuracy

### Critical Issues (Broken / Fundamentally Inaccurate Checks)

#### 1. POODLE (TLS), Zombie POODLE, GOLDENDOODLE, Sleeping POODLE — Near-100% False Positives & Identical Probes

- **Files:**
  - `vulnerabilities/poodleactive/poodleactive.go`
  - `vulnerabilities/poodletls/poodletls.go`
  - `vulnerabilities/zombiepoodle/zombiepoodle.go`
  - `vulnerabilities/goldendoodle/goldendoodle.go`
  - `vulnerabilities/sleepingpoodle/sleepingpoodle.go`
  - `integration_tests/new_vulns_test.go:150-195`

- [ ] **Fix encrypted alert parsing (`vulnerabilities/poodleactive/poodleactive.go:163-166`).**
  - *Root cause:* After `tlsConn.HandshakeContext` succeeds, all subsequent TLS records—including Alert (`0x15`) records—are **encrypted**. `readServerBehavior` reads raw bytes from `rawConn` and sets `AlertLevel = body[0]` and `AlertDescription = body[1]`. In TLS 1.1/1.2 CBC, `body[0..15]` is a fresh random explicit IV (and in TLS 1.0, ciphertext). Two connections to a completely patched server returning the exact same encrypted `bad_record_mac` alert produce different random bytes in `body[0:2]`, so `behaviorSignature(first) != behaviorSignature(second)` evaluates to `true` with probability $1 - 2^{-16} \approx 99.998\%$.
  - *Symptom in tests:* `integration_tests/new_vulns_test.go:150-195` asserts `expected: "yes"` for all four checks against `127.0.0.1:443` (**patched nginx 1.30.0 + OpenSSL 3.5.7** in `integration_tests/docker-compose.yml:2-10`).
  - *Remediation:* Implement a TLS record layer with derived session keys so alert records are properly decrypted before inspecting alert level and description. Update `integration_tests/new_vulns_test.go` to expect `"no"` on patched OpenSSL 3.5.7.

- [ ] **Drain HTTP response and stop replaying sequence number `#0` (`vulnerabilities/poodleactive/poodleactive.go:100-128`).**
  - *Root cause:* `runMalformedRecordProbe` writes a valid `GET / HTTP/1.0\r\n\r\n`, never drains the server's HTTP response (or `close_notify`), then mutates and replays that same ciphertext record directly to `rawConn`. `readServerBehavior` races against the HTTP response from the first request, and replaying sequence `#0` as sequence `#1` guarantees an invalid MAC regardless of mutation.
  - *Remediation:* Send crafted records on a clean record stream with incremented TLS sequence numbers (or drain the prior response completely and encrypt a new record with the proper sequence number).

- [ ] **Craft valid cryptographic mutations (`vulnerabilities/poodleactive/poodleactive.go:206-215`).**
  - *Root cause:* `mutateMACArea` flips bit 0 of `record[5]` (which is the explicit IV in TLS 1.1/1.2, corrupting plaintext block 0 rather than the MAC), and `mutatePaddingArea` flips the last byte of the last ciphertext block (randomizing the entire last decrypted block). Neither probe actually constructs valid-MAC/bad-padding or valid-padding/bad-MAC records.
  - *Remediation:* Encrypt probes using known session keys to construct exact test vectors (e.g., valid MAC + corrupted non-final padding byte, valid padding + invalid MAC, invalid padding + valid MAC, etc.).

- [ ] **Differentiate the four distinct vulnerabilities.**
  - *Root cause:* `poodletls`, `zombiepoodle`, `goldendoodle`, and `sleepingpoodle` all delegate verbatim to the same `poodleactive.CheckPaddingOracle`.
  - *Remediation:* Implement distinct probe and classification logic for each:
    - **POODLE-TLS (CVE-2014-8730):** Construct a record with a **valid MAC** and **corrupted non-final padding bytes**, and check whether the server *accepts* it.
    - **Zombie POODLE / GOLDENDOODLE / Sleeping POODLE:** Implement distinct CBC padding-oracle test vectors (padding/MAC error combinations) and decrypt the server's alert responses to classify each oracle type accurately.

- [ ] **Expand cipher suite list beyond static RSA-CBC (`vulnerabilities/poodleactive/poodleactive.go:81-85`).**
  - *Root cause:* Only offers 3 `TLS_RSA_*` CBC suites, ignoring ECDHE/DHE CBC suites. Servers with ECDHE-CBC enabled (and static RSA disabled) pass `HasTLSCBCSupport` and then fail with `"error"` during `CheckPaddingOracle`.
  - *Remediation:* Support ECDHE/DHE CBC suites (or negotiate using the CBC suites discovered by `tlsprofile`).

#### 2. Ticketbleed (CVE-2016-9244) — Tests the Wrong Protocol Field (100% False Negative)

- **Files:** `vulnerabilities/ticketbleed/ticketbleed.go:29-77`

- [ ] **Replace single-handshake extension length check with two-handshake resumption probe.**
  - *Root cause:* Performs a single `simulator.PerformTLSHandshake(0x0303, nil, nil, addr)` (which sends neither a `session_ticket` extension nor a short Session ID) and flags vulnerable if the `ServerHello`'s `session_ticket` extension (`0x0023`) has `length > 0`. Per RFC 5077 §3.2, a `ServerHello`'s `session_ticket` extension is always 0 bytes—even on Ticketbleed-vulnerable F5 BIG-IP appliances.
  - *Remediation:* Implement the actual CVE-2016-9244 two-handshake test:
    1. Complete a full handshake advertising an empty `session_ticket` extension (`0x0023`) to receive a `NewSessionTicket`.
    2. Start a **resumption handshake** presenting that ticket alongside a **1-byte Session ID** (e.g., `0x01`).
    3. Flag vulnerable when the server echoes a **32-byte Session ID** containing the 1 sent byte plus **31 bytes of leaked memory** (confirm by verifying the 31 trailing bytes are non-zero / differ across two resumption probes).

#### 3. Client-Initiated Renegotiation (CVE-2011-1473) — Wrong Handshake Phase (100% False Negative)

- **Files:** `vulnerabilities/clientreneg/clientreneg.go:60-116`, `vulnerabilities/clientreneg/clientreneg.go:145-162`

- [ ] **Complete the initial handshake before attempting renegotiation (`vulnerabilities/clientreneg/clientreneg.go:60-116`).**
  - *Root cause:* Sends `firstHello`, reads a single `conn.Read` chunk (max 4096 bytes) containing `ServerHello`, and immediately sends a plaintext `secondHello` without completing the first TLS handshake (`ClientKeyExchange` / `ChangeCipherSpec` / `Finished`). Sending a second plaintext `ClientHello` while the server expects `ClientKeyExchange` is an `unexpected_message` violation on **every** TLS server, including servers that allow client-initiated renegotiation.
  - *Remediation:* Complete the initial TLS handshake first, then initiate renegotiation **inside the encrypted TLS session** (and check whether the server accepts a second `ClientHello` / completes the renegotiation handshake).

- [ ] **Fix single 4096-byte `conn.Read` (`vulnerabilities/clientreneg/clientreneg.go:145-162`).**
  - *Root cause:* If the server's first flight exceeds 4096 bytes (e.g., a certificate chain), leftover bytes from handshake #1 bleed into `secondResp`.
  - *Remediation:* Parse complete TLS records in a loop rather than reading a single fixed 4096-byte chunk.

- [ ] **Offer modern cipher suites (not just 3 static RSA-CBC suites).**
  - *Root cause:* Only offers `0x002F`, `0x0035`, `0x000A`, so servers without static RSA never return the first `ServerHello`.
  - *Remediation:* Offer standard ECDHE and RSA suites (or use Go's TLS client / negotiated suites from the profiler).

- [ ] **Distinguish insecure vs. secure client-initiated renegotiation.**
  - *Root cause:* Does not distinguish insecure renegotiation (CVE-2009-3555, missing RFC 5746 `renegotiation_info`) from secure client-initiated renegotiation (CVE-2011-1473).
  - *Remediation:* Record and report whether RFC 5746 `renegotiation_info` (`0xff01`) was negotiated alongside whether client-initiated renegotiation is accepted.

#### 4. LOGJAM (CVE-2015-4000) — Dead Check (100% False Negative)

- **Files:** `vulnerabilities/logjam/logjam.go:16-21`, `vulnerabilities/tlsprofile/profiler.go:413-434`

- [ ] **Add `DHE_EXPORT` and standard `DHE` cipher suites to `tlsprofile` probing.**
  - *Root cause:* `logjam.go` checks for `0x0011`, `0x0014`, `0x0063`, `0x0065` (`DHE_*_EXPORT_*` suites), but **none of those suites are probed by `tlsprofile`**—neither Go's `crypto/tls` nor `simulatorCipherSuitesForVersion` includes any DHE or `DHE_EXPORT` cipher suites. Against any real target, `LOGJAM.Check` can **never** return `"yes"`.
  - *Remediation:* Add `DHE_EXPORT` suites (`0x0011`, `0x0014`, `0x0063`, `0x0065`) and standard `TLS_DHE_*` suites to `simulatorCipherSuitesForVersion` (and ensure the simulator supports them).

- [ ] **Inspect `ServerKeyExchange` DH prime bit-lengths on standard `TLS_DHE_*` suites.**
  - *Root cause:* Does not check DH group sizes (512/768/1024-bit), which is the other half of CVE-2015-4000.
  - *Remediation:* Parse the DH modulus `p` from `ServerKeyExchange` when a `DHE` suite is negotiated and flag weak primes (<= 1024 bits; distinguish 512-bit export vs. 768/1024-bit weak DH).

#### 5. ROBOT (CVE-2017-13099) — Missing CCS/Finished, Single Oracle Vector, Invalid `c >= N`, Missing SNI

- **Files:** `vulnerabilities/robot/robot.go`

- [ ] **Send `ChangeCipherSpec` and `Finished` after `ClientKeyExchange` (`vulnerabilities/robot/robot.go:78-111`).**
  - *Root cause:* Only sends `ClientKeyExchange` and waits 1.2s. Per the ROBOT paper, most vulnerable implementations (including "Weak" and many "Strong" oracles) do not expose the Bleichenbacher oracle until after `ChangeCipherSpec` and `Finished` are received; waiting after `ClientKeyExchange` alone causes both probes to time out (false negative).
  - *Remediation:* Follow `ClientKeyExchange` with `ChangeCipherSpec` and an encrypted `Finished` message (using a random/dummy master secret for malformed probes, and real keys for the valid control probe) and compare responses (including alert codes, record types, TCP close/reset, and timeouts).

- [ ] **Test the full set of PKCS#1 v1.5 malformed probe classes.**
  - *Root cause:* Only compares 1 valid ciphertext against 1 random ciphertext.
  - *Remediation:* Probe distinct malformed PKCS#1 v1.5 classes: `0x00 0x02` + wrong TLS version, wrong PMS length / misplaced `0x00` separator, missing `0x00` separator, invalid `0x00 0x01` prefix, etc.

- [ ] **Ensure malformed ciphertexts satisfy `c < N` (`vulnerabilities/robot/robot.go:265-270`).**
  - *Root cause:* `rand.Read(encrypted)` produces values `>= N` up to ~50% of the time depending on the top bits of the RSA modulus `N`. Servers often reject `c >= N` as an invalid RSA input *before* PKCS#1 unpadding—even on patched servers—creating spurious differences.
  - *Remediation:* Generate malformed ciphertexts as `m^e mod N` (or reduce strictly modulo `N` with `big.Int`).

- [ ] **Encode SNI, `signature_algorithms`, and RSA-GCM/SHA256 suites in `buildClientHello` (`vulnerabilities/robot/robot.go:318-355`).**
  - *Root cause:* Constructs a `tls.Config` with `ServerName: host` and never encodes an SNI extension (or any extensions at all), and omits `TLS_RSA_WITH_AES_{128,256}_GCM_SHA{256,384}` and `SHA256` CBC suites.
  - *Remediation:* Remove the unused `tls.Config`, encode SNI (when host is not an IP) and required extensions, and include RSA-GCM and RSA-CBC-SHA256/SHA384 cipher suites.

- [ ] **Return `"no"` instead of `"error"` on non-RSA servers (`vulnerabilities/robot/robot.go:176-178`).**
  - *Root cause:* A `handshake_failure` alert (normal for modern TLS 1.2/1.3 servers without static RSA) returns `Vulnerable = "error"` with an error instead of `"no"`.
  - *Remediation:* Treat `handshake_failure` / lack of static RSA key exchange (and non-RSA certificates) as `notVulnerable` (`"no"`), reserving `"error"` for transport/parse failures.

- [ ] **Reassemble fragmented `Certificate` handshake messages (`vulnerabilities/robot/robot.go:184-199`).**
  - *Root cause:* Assumes the `Certificate` handshake message fits inside one TLS record; fragmented certificate chains hit `i+4+msgLen > len(body)` and silently drop the certificate.
  - *Remediation:* Buffer handshake-record payloads across TLS records before framing individual handshake messages.

---

### High-Severity Issues

#### 6. Opossum (CVE-2025-49812) — Wrong Target Port Behavior & Incomplete Signal

- **Files:** `vulnerabilities/opossum/opossum.go`, `integration_tests/new_vulns_test.go:232-241`

- [ ] **Handle HTTPS / implicit TLS ports properly.**
  - *Root cause:* Sends plaintext `GET / HTTP/1.1` with `Upgrade: TLS/1.0` directly to `host:port`. `integration_tests/new_vulns_test.go:233` runs it on port `443`, which only returned `"no"` because nginx responds with HTTP `400 Bad Request` to plaintext HTTP on an SSL listener. Against Go `crypto/tls`, Envoy, HAProxy, etc., sending plaintext HTTP to port 443 returns a binary TLS alert or EOF, causing `Opossum.Check` to return `"error"`.
  - *Remediation:* Detect/handle implicit TLS listeners appropriately (or explicitly scope HTTP `Upgrade: TLS/*` probing to plaintext HTTP ports and treat non-HTTP TLS alert responses as not applicable / not vulnerable).

- [ ] **Validate actual TLS upgrade / Opossum conditions beyond HTTP `101`.**
  - *Root cause:* Treats any `101 Switching Protocols` with `Upgrade: *tls*` as vulnerable without completing a TLS handshake after upgrade, testing for request desynchronization / cross-protocol implicit+opportunistic TLS (the actual Opossum condition), probing `TLS/1.2`/`TLS/1.3` upgrade headers, or handling SMTP/IMAP/POP3/FTP STARTTLS.
  - *Remediation:* Probe `TLS/1.0`–`TLS/1.3` upgrade tokens, verify an actual TLS handshake occurs after `101`, and extend/check cross-protocol / STARTTLS desynchronization behavior as required for CVE-2025-49812.

#### 7. `tlsprofile.Profiler` — 5s Context Budget vs. Sequential Probing & Silent Unreachable-Host Failures

- **Files:** `vulnerabilities/tlsprofile/profiler.go:97-234`, `vulnerabilities/tlsprofile/profiler.go:258-277`

- [ ] **Fix timeout cascade and propagate `ctx` / `p.Timeout` to simulator probes.**
  - *Root cause:* Every support-based check creates a **5-second total `context.WithTimeout`**, then calls `profiler.Build(ctx, host, port)` which runs dozens of probes **sequentially** (4 Go version probes + 6 simulator version probes + ~35 cipher suite probes per supported version + compression probes). Because `tls-simulator`'s `readUntilIdle` waits **2 full seconds** per successful ServerHello, even a single TLS 1.2 + TLS 1.3 server exceeds 5 seconds during version probing alone:
    - Simulator probes (`performSimulatorHandshakeFunc`) **completely ignore `ctx` and `p.Timeout`** (creating their own `context.Background()` 5s timeout inside `tls-simulator`), so they keep running past expiry.
    - Go-native cipher probes and `probeCompressionSupport` then run with the **already-expired `ctx`**, silently dropping Go-detected cipher suites (`probeCipherSuite` swallows all errors!) and causing `CRIME.Check` to fail with `"unable to determine tls compression support"`.
  - *Remediation:*
    - Pass `ctx` / timeout into `tls-simulator` (or add a context-aware API in `tls-simulator`).
    - Run independent probes concurrently with bounded concurrency (e.g., worker pool / semaphore) and use a realistic overall timeout budget.
    - Stop silently dropping Go cipher-probe errors when `ctx.Err() != nil`—record or return cancellation/deadline errors distinctly.

- [ ] **Return an error (not empty profile) when all probes fail / host is unreachable.**
  - *Root cause:* If the host is down, DNS fails, or the port is closed on every probe, `Profiler.Build` still returns `(emptyProfile, nil)`. Every downstream check (`rc4`, `beast`, `drown`, `poodlessl`, `crime`, `freak`, `logjam`, `poodletls`, etc.) then reports **`Vulnerable = "no"`, `err = nil`** instead of `"error"`.
  - *Remediation:* Track whether any probe reached the server and received a valid TLS/protocol response; if every probe failed with connectivity/DNS/timeout errors, return a non-nil error so downstream checks set `Vulnerable = "error"`.

#### 8. DROWN (CVE-2016-0800) — Conflates FREAK with DROWN

- **Files:** `vulnerabilities/drown/drown.go:57-64`, `vulnerabilities/freak/freak.go:18`, `vulnerabilities/tlsprofile/profiler.go:413-434`

- [ ] **Stop flagging TLS `RSA_EXPORT` suites alone as DROWN vulnerable (`vulnerabilities/drown/drown.go:57-64`).**
  - *Root cause:* When SSLv2 is **disabled**, `drown.go` still reports `Vulnerable = "yes"` (`Signal = "export_cipher_risk"`) if TLS 1.0–1.2 `RSA_EXPORT` suites are supported. That is **FREAK (CVE-2015-0204)**, not DROWN—DROWN strictly requires SSLv2 support (on this host or another host sharing the same RSA private key).
  - *Remediation:* Require SSLv2 support to report `Vulnerable = "yes"` for DROWN (keep `export_cipher_risk` only as an informational/secondary signal if desired, without marking `Vulnerable = "yes"`—or move it exclusively to `freak`).

- [ ] **Add missing `0x0006` (`TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5`) to `simulatorCipherSuitesForVersion` (`vulnerabilities/tlsprofile/profiler.go:413-434`).**
  - *Root cause:* Both `drown.go` and `freak.go:18` check for `0x0006`, but `tlsprofile` never probes it.
  - *Remediation:* Add `0x0006` to `simulatorCipherSuitesForVersion` (along with any other missing export suites).

#### 9. CRIME (CVE-2012-4929) — Fails on Modern TLS 1.2 Servers & Wrong Compression Preference Order

- **Files:** `vulnerabilities/crime/crime.go:42-58`, `vulnerabilities/tlsprofile/compression_probe.go:55-56`, `vulnerabilities/tlsprofile/compression_probe.go:81-84`

- [ ] **Include modern AEAD and SHA256/SHA384 cipher suites in `buildCompressionClientHello` (`vulnerabilities/tlsprofile/compression_probe.go:55`).**
  - *Root cause:* Only offers `simulatorCipherSuitesForVersion` (17 legacy CBC/RC4 suites—**no GCM, no ChaCha20, no SHA256/SHA384 CBC, no ECDSA-AES**). Any modern TLS 1.2 server that only enables AEAD suites returns `handshake_failure`, leaving `CompressionProbedVersions` empty while `SupportedVersions` has TLS 1.2, so `crime.go:42-58` returns **`Vulnerable = "error"`**.
  - *Remediation:* Offer the full set of Go-native + legacy cipher suites (including TLS 1.2 ECDHE/RSA GCM and ChaCha20-Poly1305 suites) when probing compression.

- [ ] **Offer DEFLATE (`0x01`) before Null (`0x00`) (`vulnerabilities/tlsprofile/compression_probe.go:56`).**
  - *Root cause:* Sends `CompressionMethods: []uint8{ftls.CompressionNone, 0x01}` with **Null first**. Servers honoring client preference select `0x00` (Null) even when DEFLATE (`0x01`) is enabled, causing false negatives.
  - *Remediation:* Change order to `[]uint8{0x01, ftls.CompressionNone}` (and optionally include LZS `0x40` before `CompressionNone`).

- [ ] **Match TLS record version and extensions to the probed protocol version (`vulnerabilities/tlsprofile/compression_probe.go:81-84`).**
  - *Root cause:* Record version is hardcoded to `0x03 0x03` and TLS 1.2 extensions (`ALPN`, `signature_algorithms`) are sent even when probing SSLv3/TLS 1.0, which strict legacy servers reject.
  - *Remediation:* Set the record header version to match `version` (e.g., `0x03 0x00` for SSLv3, `0x03 0x01` for TLS 1.0) and omit TLS 1.2-only extensions (`signature_algorithms`, etc.) for SSLv3/TLS 1.0/1.1 where incompatible.

---

### Medium-Severity Issues

#### 10. BEAST (CVE-2011-3389), RC4 (CVE-2013-2566), POODLE (SSL) (CVE-2014-3566) — Incomplete Coverage

- [ ] **BEAST (`vulnerabilities/beast/beast.go:38-62`):**
  - Check **SSL 3.0 + CBC** in addition to TLS 1.0 + CBC.
  - Replace `strings.Contains(tls.CipherSuiteName(suite), "_CBC_")` with a shared, complete CBC helper—`tls.CipherSuiteName` returns `"0xXXXX"` for legacy/removed suites such as `0x0008`, `0x0009`, `0x0061`, `0x0062`, and `0xC012` (`TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA`), causing false negatives.
- [ ] **RC4 (`vulnerabilities/rc4/rc4.go:16-21`):**
  - Expand beyond the 4 hardcoded suites (`0x0004`, `0x0005`, `0xC007`, `0xC011`) to include RC4 export suites already probed by `tlsprofile` (`0x0003`, `0x0060`, `0x0064`), ECDH/anon/PSK RC4 suites, and SSLv2 RC4 suites.
- [ ] **POODLE (SSL) (`vulnerabilities/poodlessl/poodlessl.go:18-22`):**
  - Add missing CBC suites (`0xC012`, `0x0061`, `0x0062`) to the shared CBC helper.
  - Probe DHE-CBC suites (e.g., `0x0033`, `0x0039`, `0x0016`) in `tlsprofile`.
  - Ensure SSLv3 probes in `tls-simulator` use SSLv3 record version (`0x03 0x00`) without TLS 1.2-only extensions.

---

## Part 2: Non-Idiomatic Go & Engineering Issues

- [ ] **Eliminate copy-paste duplication & package sprawl.**
  - `vulnerabilities/poodletls/poodletls.go`, `vulnerabilities/zombiepoodle/zombiepoodle.go`, `vulnerabilities/goldendoodle/goldendoodle.go`, and `vulnerabilities/sleepingpoodle/sleepingpoodle.go` are four identical 67-line files (plus four identical 137-line test files).
  - `const (notVulnerable = "no"; vulnerable = "yes"; testFailed = "error")`, `buildProfile`, `serverNameFromHost`, `isTimeoutError`, `isCBCSuite`, and raw TLS record parsing are copy-pasted across packages with drift (e.g., 3 different `isCBCSuite` implementations in `beast`, `poodlessl`, and `poodlecommon`). Consolidate into an `internal/` package (e.g., `internal/tlsutil` or `internal/result`).
  - Test mocks (`stubConn`, `dummyAddr`, `timeoutErr`, `nonTimeoutNetErr`, `stubNoopStartTLS`) are duplicated across 5+ `*_test.go` files; consolidate into an internal test helper package.

- [ ] **Accept `context.Context` and reusable `*tlsprofile.Profile` in public APIs.**
  - None of the 15 new `Check(host, port string) error` methods (nor `poodleactive.CheckPaddingOracle`) accept `context.Context`, so callers cannot cancel or supply custom timeouts.
  - Add `CheckContext(ctx context.Context, host, port string) error` (and `CheckWithProfile(profile *tlsprofile.Profile) error` for profile-based checks) to avoid executing 50–100+ redundant TCP connections per check when scanning one host for multiple vulnerabilities.

- [ ] **Remove `panic` in library code (`vulnerabilities/robot/robot.go:343-345`).**
  - `buildClientHello` calls `panic(fmt.Sprintf("client hello too large: %d bytes", length))` instead of returning `([]byte, error)`. Library code should never panic on runtime data.

- [ ] **Remove dead / misleading code.**
  - `vulnerabilities/robot/robot.go:319-329`: Constructs a `&tls.Config{ServerName: host, MinVersion: ..., MaxVersion: ..., CipherSuites: ...}` and ignores every field except `CipherSuites`.
  - `vulnerabilities/ticketbleed/ticketbleed.go:33-39`: Creates a 5s timeout `ctx`, immediately runs a non-blocking `select { case <-ctx.Done(): ... default: }` (unreachable dead branch), and never passes `ctx` anywhere.
  - `vulnerabilities/tlsprofile/profiler.go:258-277`: `probeCipherSuite` returns `(bool, error)` where `error` is unconditionally `nil`.
  - `vulnerabilities/opossum/opossum.go:120-124`: Four `strings.Contains(upgrade, "tls/1.x")` checks are completely subsumed by the final `strings.Contains(upgrade, "tls")`.
  - `vulnerabilities/tlsprofile/compression_probe.go:167-173`: Checks `handshakeLenUint > (1<<31 - 1)` and `handshakeLen < 0` on a 24-bit unsigned integer (max `16,777,215`).

- [ ] **Fix IPv6 & HTTP `Host` header formatting.**
  - `vulnerabilities/ticketbleed/ticketbleed.go:41`: Uses `host + ":" + port` instead of `net.JoinHostPort(host, port)` (breaks on IPv6).
  - `vulnerabilities/opossum/opossum.go:75`: Writes `"Host: " + host` without IPv6 brackets or non-80 port.

- [ ] **Fix error handling & network I/O anti-patterns.**
  - `vulnerabilities/clientreneg/clientreneg.go:154-156`: Discards the underlying timeout error and returns `errors.New("timeout")`, breaking `errors.Is`/`errors.As`.
  - `vulnerabilities/poodleactive/poodleactive.go:142-160` & `vulnerabilities/robot/robot.go:370`: Check `errors.Is(err, io.EOF)` after `io.ReadFull`, missing `io.ErrUnexpectedEOF`, `syscall.ECONNRESET`, and `syscall.EPIPE` (compare with existing `vulnerabilities/ccs/ccs.go:244-266`).
  - Hardcoded 1s–2s `conn.SetReadDeadline`/`SetWriteDeadline` calls ignore the caller's `ctx.Deadline()`.
  - `vulnerabilities/tlsprofile/profiler.go:186-230`: Uses `sort.Slice` even though `slices` is already imported in the same file (`slices.Sort` is cleaner in Go 1.21+).
  - `vulnerabilities/tlsprofile/profiler.go:322-331` & `vulnerabilities/poodleactive/poodleactive.go:69-89`: Redundantly `defer conn.Close()` and `defer tlsConn.Close()` on the same socket.
  - `vulnerabilities/tlsprofile/profiler.go:98-100` & `vulnerabilities/tlsprofile/profiler_test.go:20`: Checking `if ctx == nil` and testing `Build(nil, ...)` with `//nolint:staticcheck` goes against Go's `context` convention (`SA1012`).

- [ ] **Replace package-level mutable globals used for dependency injection.**
  - Expanding `var dialContextFunc`, `var startTLSFunc`, `var profileBuilderFunc`, etc. across 17 packages prevents `t.Parallel()` and creates global test coupling. Inject optional dependencies via struct fields (defaulting to production implementations when `nil`) or functional options.

- [ ] **Clean up dead linter exclusions and stale docs.**
  - [x] Update `AGENTS.md` to match the intentionally simplified `.golangci.yml` and require `make quality` and `make security`.
  - [ ] Remove dead exclusion rules for removed linters (`godot`, `gosec`) in `.golangci.yml:31-39`.
  - [ ] Update stale doc comments in `vulnerabilities/poodletls/poodletls.go:27` (and sibling POODLE packages) and `README.md:155-158` that still describe the checks as prerequisite-only instead of active probes.
