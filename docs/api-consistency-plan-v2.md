# API Consistency Plan (v2): `tls-vuln-checker`

This document describes the agreed plan for making all 18 vulnerability checks in `github.com/jsandas/tls-vuln-checker/v2` consistent for calling applications while remaining on the `v2` module path.

## 1. Design Decisions

- **Keep mutable check structs:** Retain the existing struct-based API (`Vulnerable string`, `Check`, `CheckContext`, `CheckWithProfile`) rather than splitting config and results into separate types, minimizing churn for calling applications.
- **Shared public `vulnerabilities/result` package:** Promote `internal/result` to `vulnerabilities/result` to export status constants (`Vulnerable`, `NotVulnerable`, `Error`), transport function aliases (`DialFunc`, `StartTLSFunc`), and common interfaces (`Checker`, `ProfileChecker`).
- **Stay on `v2` and keep helper packages public:** Keep the `github.com/jsandas/tls-vuln-checker/v2` import path and leave `vulnerabilities/poodleactive` and `vulnerabilities/poodlecommon` public.
- **Uniform core contract, check-specific extras:** Preserve domain-specific methods and metadata fields across checks:
  - `debianweakkey`: `CheckPublicKey`, `CheckCertificate`, `BlacklistFS`, `BlacklistDir`, `Signal`, `KeyType`, `KeySize`, `ErrBlacklistNotFound`
  - `heartbleed`: `ExtensionEnabled`, `CheckVersionContext`
  - `logjam`: `Signal`, `DHGroupBits`
  - `drown`: `Signal`
  - `clientreneg`: `SecureRenegotiation`, `RenegotiationMode`
  - `opossum`: `Protocol`, `Signal` (and omit `StartTLS` because it implements raw STARTTLS desync probing itself)
  - `poodletls`, `zombiepoodle`, `goldendoodle`, `sleepingpoodle`: `OracleProbe`

---

## 2. Current State Audit (All 18 Vulnerability Checks)

The 18 checks currently fall into **five distinct API patterns**:

| Pattern | Checks | `CheckWithProfile` | `ProfileBuilder` | `DialContext` | `StartTLS` | `Timeout` | `nil` Profile Handling |
|---|---|---|---|---|---|---|---|
| **1. Passive profile checks (7)** | `beast.BEAST`, `crime.CRIME`, `drown.DROWN`, `freak.FREAK`, `logjam.LOGJAM`, `poodlessl.POODLESSL`, `rc4.RC4` | `(profile)` (no `ctx`) | Yes | No | No | No (`15s` hardcoded) | `crime`: returns `"error"`; **other 6 silently return `"no"`** |
| **2. Hybrid offline/network (1)** | `debianweakkey.DebianWeakKey` | `(profile)` (no `ctx`) | Yes (optional; 1-RTT fetch when nil) | Yes | Yes | No (`15s` hardcoded) | Returns `"error"` (also validates `host`/`port` and resets via `reset()`) |
| **3. Profile + raw active (2)** | `ccs.CCSInjection`, `heartbleed.Heartbleed` | `(ctx, profile)` | Yes (auto-wires `DialContext`/`StartTLS`) | Yes | Yes | No (`15s` hardcoded) | Returns `"error"` (also validates `Host`/`Port`) |
| **4. `poodleactive`-backed (4)** | `poodletls.POODLETLS`, `zombiepoodle.ZombiePOODLE`, `goldendoodle.GOLDENDOODLE`, `sleepingpoodle.SleepingPOODLE` | `(ctx, profile)` | Yes (`poodleactive.ProfileBuilderFunc`) | No (buried in `poodleactive.Prober`) | No (buried in `poodleactive.Prober`) | No (`Check` passes `context.Background()`; `RunCheck` applies two separate `15s` timeouts) | **`RunCheckWithProfile` silently returns `"no"`** |
| **5. Active-only (4)** | `ticketbleed.Ticketbleed`, `clientreneg.ClientInitiatedRenegotiation`, `robot.ROBOT`, `opossum.Opossum` | Missing | No | Yes (all 4) | Yes (`opossum` omits intentionally) | No (`15s` / `15s` / `20s` / `10s` hardcoded) | N/A (also no upfront `host == ""` / `port == ""` validation) |

### Cross-Cutting Gaps

- **Status constants trapped in `internal/result`:** Callers cannot import `"yes"`, `"no"`, or `"error"` (only `poodleactive` re-exports them as `ResultVulnerable`, `ResultNotVulnerable`, `ResultError`).
- **Unexported metadata constants:** All `Signal`, `Protocol`, and `RenegotiationMode` values are unexported inside `drown`, `logjam`, `debianweakkey`, `clientreneg`, and `opossum`.
- **JSON tag mismatches:**
  - `drown.DROWN.Signal` uses `` `json:"signal"` `` (missing `omitempty`, unlike `logjam`, `debianweakkey`, and `opossum`).
  - `heartbleed.Heartbleed.ExtensionEnabled` uses `` `json:"extension"` `` instead of camelCase `` `json:"extensionEnabled"` ``.
- **Uneven field resets on struct reuse:** `debianweakkey` calls `reset()` and `heartbleed` resets `ExtensionEnabled`, while other checks rely on overwriting each field on every branch.

---

## 3. Phased Implementation Plan

### Phase 1: Shared Public `vulnerabilities/result` Package

Create `vulnerabilities/result/result.go` exporting:

```go
package result

import (
	"context"
	"net"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	// NotVulnerable indicates the check completed and found no vulnerability.
	NotVulnerable = "no"
	// Vulnerable indicates the check detected the target vulnerability.
	Vulnerable = "yes"
	// Error indicates the check could not complete due to an error.
	Error = "error"
)

// DialFunc establishes a network connection using ctx.
type DialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// StartTLSFunc upgrades an established connection to TLS using STARTTLS.
type StartTLSFunc = func(ctx context.Context, conn net.Conn, port string) error

// Checker is implemented by every vulnerability check.
type Checker interface {
	Check(host, port string) error
	CheckContext(ctx context.Context, host, port string) error
	Status() string
}

// ProfileChecker is implemented by vulnerability checks that accept a pre-built TLS profile.
type ProfileChecker interface {
	Checker
	CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error
}
```

Details:
- **No import cycle:** `vulnerabilities/result` imports `vulnerabilities/tlsprofile`, which only imports `internal/tlsutil` (not `result`).
- **Untyped string constants:** Keeping `NotVulnerable`, `Vulnerable`, and `Error` untyped preserves compatibility with existing `Vulnerable string` fields without casts.
- **Remove `internal/result/result.go`:** Update all packages (and unit tests) to import `github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result`.
- **Keep `poodleactive.Result*` aliases:** Leave `ResultNotVulnerable`, `ResultVulnerable`, and `ResultError` in `vulnerabilities/poodleactive/poodleactive.go`, pointing at `vulnerabilities/result.*` to avoid breaking callers of `poodleactive`.

---

### Phase 2: Unify `CheckWithProfile(ctx, profile)` & `Status() string` Across All 18 Checks

1. **`Status() string` and interface assertions:**
   - Add `Status() string` (returning the receiver's `Vulnerable` field) on all 18 check structs.
   - Add a compile-time assertion `var _ result.ProfileChecker = (*CheckType)(nil)` in each package.

2. **8 passive/offline checks** (`beast`, `crime`, `drown`, `freak`, `logjam`, `poodlessl`, `rc4`, `debianweakkey`):
   - Change signature to `CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error`.
   - Reset result fields at entry.
   - Check `if err := ctx.Err(); err != nil` before evaluating (setting `Vulnerable = result.Error` and returning `err`).
   - Reject `profile == nil` by setting `Vulnerable = result.Error` and returning an error (fixing the silent `"no"` false negative in `beast`, `drown`, `freak`, `logjam`, `poodlessl`, and `rc4`).

3. **`poodleactive`-backed checks** (`poodletls`, `zombiepoodle`, `goldendoodle`, `sleepingpoodle`):
   - Update `poodleactive.RunCheckWithProfile` to check `ctx.Err()` and reject `profile == nil || profile.Host == "" || profile.Port == ""` by returning `(result.Error, err)` (fixing the silent `"no"` returned when `poodlecommon.HasTLSCBCSupport(nil)` returns `false`).

4. **4 active-only checks** (`ticketbleed`, `clientreneg`, `robot`, `opossum`):
   - Add optional `ProfileBuilder tlsprofile.BuilderFunc` (`json:"-"`) and `CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error`.
   - In `CheckContext`, only invoke `ProfileBuilder` when it is non-nil (matching `debianweakkey`), so standalone active checks remain fast and do not trigger a full `tlsprofile.Build`.
   - Reject `profile == nil || profile.Host == "" || profile.Port == ""` (setting `Vulnerable = result.Error` and returning an error) and respect `ctx.Err()`.
   - Short-circuit behavior when a profile is supplied:
     - **`ticketbleed` and `clientreneg`:** Return `result.NotVulnerable` if the profile supports none of TLS 1.0, TLS 1.1, or TLS 1.2 (e.g., TLS 1.3-only hosts). Otherwise run the active probe against `profile.Host`, `profile.Port`.
     - **`robot`:** Return `result.NotVulnerable` if the profile supports none of TLS 1.0–1.2, or if `profile.PublicKey()` is non-nil and is not `*rsa.PublicKey`.
       > **Pitfall:** Do **not** short-circuit `robot` solely because no static RSA cipher suite appears in `profile.SupportedCipherSuites`. `TLS_RSA_WITH_AES_256_CBC_SHA256` is not probed by Go's `crypto/tls` cipher list in `tlsprofile`, so short-circuiting on missing suites would cause false negatives.
     - **`opossum`:** Validate `profile == nil || profile.Host == "" || profile.Port == ""`, then delegate to `CheckContext(ctx, profile.Host, profile.Port)`. Document that plaintext HTTP endpoints (such as port 80) should still call `CheckContext` directly because `tlsprofile.Build` requires TLS.

---

### Phase 3: Standardize Transport & Timeout Configuration

Add the following configuration fields (all tagged `` `json:"-"` ``) across all 18 check structs:

- `DialContext result.DialFunc`
- `StartTLS result.StartTLSFunc` (omitted only on `opossum`, which performs raw STARTTLS desync probing itself)
- `Timeout time.Duration` (when `<= 0`, falls back to each check's existing default timeout)

Default timeouts preserved per check:
- `15s`: `beast`, `ccs`, `clientreneg`, `crime`, `debianweakkey`, `drown`, `freak`, `goldendoodle`, `heartbleed`, `logjam`, `poodlessl`, `poodletls`, `rc4`, `sleepingpoodle`, `ticketbleed`, `zombiepoodle`
- `20s`: `robot`
- `10s`: `opossum`

Wiring rules:
- **7 passive checks** (`beast`, `crime`, `drown`, `freak`, `logjam`, `poodlessl`, `rc4`): When `ProfileBuilder == nil` and any of `DialContext`, `StartTLS`, or `Timeout > 0` is set, construct a fallback `*tlsprofile.Profiler` with those fields (matching the existing pattern in `ccs` and `heartbleed`).
- **`ccs` and `heartbleed`:** Pass `Timeout` through when constructing the fallback `*tlsprofile.Profiler`.
- **`debianweakkey`:** Pass `Timeout` through to the fallback `*tlsprofile.Profiler` when used, and apply `Timeout` in `Check()`.
- **4 active POODLE wrappers** (`poodletls`, `zombiepoodle`, `goldendoodle`, `sleepingpoodle`):
  - Wire `DialContext`, `StartTLS`, and `Timeout` into both the fallback `*tlsprofile.Profiler` (when `ProfileBuilder == nil`) and the fallback `*poodleactive.Prober` (when `OracleProbe == nil`).
  - Apply a single overall timeout in `Check()` (defaulting to `15s`) instead of passing `context.Background()` to `poodleactive.RunCheck` (which currently creates two separate `15s` timeouts for profiling and probing — up to `30s` total).
  - Keep `poodleactive.RunCheck` honoring any existing deadline on `ctx`.
- **`ticketbleed`, `clientreneg`, `robot`, `opossum`:** Apply `Timeout` in `Check()` and pass `DialContext`/`StartTLS`/`Timeout` into fallback `*tlsprofile.Profiler` if ever needed (note: `CheckContext` only calls `ProfileBuilder` when explicitly configured).

---

### Phase 4: Export Constants, Align JSON Tags, Input Validation & State Resets

#### 4.1 Exported Constants

| Package | Constants to Export | Values |
|---|---|---|
| `drown` | `SignalNone`, `SignalSSLv2Supported`, `SignalExportCipherRisk` | `"none"`, `"sslv2_supported"`, `"export_cipher_risk"` |
| `logjam` | `SignalNone`, `SignalDHEExport`, `SignalWeakDH512`, `SignalWeakDH768`, `SignalWeakDH1024` | `"none"`, `"dhe_export"`, `"weak_dh_512"`, `"weak_dh_768"`, `"weak_dh_1024"` |
| `debianweakkey` | `SignalNone`, `SignalWeakKeyMatch`, `SignalUnsupportedKeySize`, `SignalNonRSAKey` | `"none"`, `"weak_key_match"`, `"unsupported_key_size"`, `"non_rsa_key"` |
| `clientreneg` | `ModeNone`, `ModeSecureClientInitiated`, `ModeInsecureClientInitiated` | `"none"`, `"secure_client_initiated"`, `"insecure_client_initiated"` |
| `opossum` | `ProtocolHTTP`, `ProtocolSMTP`, `ProtocolIMAP`, `ProtocolPOP3`, `ProtocolFTP`, `ProtocolImplicitTLS` | `"http"`, `"smtp"`, `"imap"`, `"pop3"`, `"ftp"`, `"implicit_tls"` |
| `opossum` | `SignalNone`, `SignalImplicitTLSOnly`, `SignalHTTPTLSUpgrade`, `SignalSTARTTLSCommandInjection` | `"none"`, `"implicit_tls_only"`, `"http_tls_upgrade"`, `"starttls_command_injection"` |

#### 4.2 Align JSON Tags

- `vulnerabilities/drown/drown.go`: change `Signal` tag from `` `json:"signal"` `` to `` `json:"signal,omitempty"` ``.
- `vulnerabilities/heartbleed/heartbleed.go`: change `ExtensionEnabled` tag from `` `json:"extension"` `` to `` `json:"extensionEnabled"` ``.

#### 4.3 Consistent Upfront Input Validation

- Add `host == "" || port == ""` validation at the start of `CheckContext` in `ticketbleed`, `clientreneg`, `robot`, and `opossum` (matching `tlsprofile.Build` and `debianweakkey`).
- On validation failure, reset metadata fields, set `Vulnerable = result.Error`, and return a descriptive error.

#### 4.4 Consistent Result-Field Resets

- Reset all exported result fields at the start of `CheckContext` and `CheckWithProfile` across all 18 checks so reusing a struct instance never leaks stale metadata from a previous run (e.g., `Signal`, `DHGroupBits`, `ExtensionEnabled`, `KeyType`, `KeySize`, `SecureRenegotiation`, `RenegotiationMode`, `Protocol`).

---

### Phase 5: Tests & Documentation

1. **Unit tests (all 18 vulnerability packages + `poodleactive`):**
   - Update all `CheckWithProfile` calls on the 8 passive/offline checks to pass `context.Background()`.
   - Switch imports from `internal/result` to `vulnerabilities/result`.
   - Add tests covering:
     - `nil` profile (and empty `Host`/`Port` for active checks) returning `result.Error` and non-nil error.
     - Pre-canceled `ctx` returning `result.Error` and `context.Canceled`.
     - Upfront empty `host`/`port` validation on `ticketbleed`, `clientreneg`, `robot`, `opossum`.
     - `DialContext`, `StartTLS`, and `Timeout` wiring (including `poodletls`/`zombiepoodle`/`goldendoodle`/`sleepingpoodle` fallback `Prober` and single overall `Check()` timeout).
     - `CheckWithProfile` short-circuit behavior on `ticketbleed`, `clientreneg`, `robot` (including verifying non-RSA short-circuit and that missing static RSA suite alone does *not* short-circuit), and `opossum`.
     - `Status()` returning the same value as `Vulnerable` and `result.ProfileChecker` compliance.
     - JSON marshaling tags for `drown.DROWN` and `heartbleed.Heartbleed`.
     - Struct reuse resetting all metadata fields.

2. **Integration tests (`integration_tests/`):**
   - Update `CheckWithProfile` calls to pass `ctx` in `support_checks_test.go` and `debianweakkey_test.go`.
   - Use `result.Vulnerable` / `result.NotVulnerable` constants where appropriate (and keep all scenarios unchanged).

3. **Documentation (`README.md`):**
   - Document `vulnerabilities/result` constants and `Checker` / `ProfileChecker` interfaces.
   - Update the API summary to reflect unified `CheckWithProfile(ctx, profile)`, `Status()`, `DialContext`/`StartTLS`/`Timeout`, and exported signal/mode/protocol constants.
   - Note that `opossum.CheckWithProfile` requires a TLS-capable profile and plaintext HTTP ports (like 80) should call `CheckContext` directly.

---

## 4. File Change Matrix

### New Files
- `vulnerabilities/result/result.go`

### Removed Files
- `internal/result/result.go`

### Modified Files
- **All 18 vulnerability checks (`.go` and `_test.go`):**
  - `vulnerabilities/beast/beast.go`, `vulnerabilities/beast/beast_test.go`
  - `vulnerabilities/ccs/ccs.go`, `vulnerabilities/ccs/ccs_test.go`
  - `vulnerabilities/clientreneg/clientreneg.go`, `vulnerabilities/clientreneg/clientreneg_test.go`
  - `vulnerabilities/crime/crime.go`, `vulnerabilities/crime/crime_test.go`
  - `vulnerabilities/debianweakkey/weakkey.go`, `vulnerabilities/debianweakkey/weakkey_test.go`
  - `vulnerabilities/drown/drown.go`, `vulnerabilities/drown/drown_test.go`
  - `vulnerabilities/freak/freak.go`, `vulnerabilities/freak/freak_test.go`
  - `vulnerabilities/goldendoodle/goldendoodle.go`, `vulnerabilities/goldendoodle/goldendoodle_test.go`
  - `vulnerabilities/heartbleed/heartbleed.go`, `vulnerabilities/heartbleed/heartbleed_test.go`
  - `vulnerabilities/logjam/logjam.go`, `vulnerabilities/logjam/logjam_test.go`
  - `vulnerabilities/opossum/opossum.go`, `vulnerabilities/opossum/opossum_test.go`
  - `vulnerabilities/poodlessl/poodlessl.go`, `vulnerabilities/poodlessl/poodlessl_test.go`
  - `vulnerabilities/poodletls/poodletls.go`, `vulnerabilities/poodletls/poodletls_test.go`
  - `vulnerabilities/rc4/rc4.go`, `vulnerabilities/rc4/rc4_test.go`
  - `vulnerabilities/robot/robot.go`, `vulnerabilities/robot/robot_test.go`
  - `vulnerabilities/sleepingpoodle/sleepingpoodle.go`, `vulnerabilities/sleepingpoodle/sleepingpoodle_test.go`
  - `vulnerabilities/ticketbleed/ticketbleed.go`, `vulnerabilities/ticketbleed/ticketbleed_test.go`
  - `vulnerabilities/zombiepoodle/zombiepoodle.go`, `vulnerabilities/zombiepoodle/zombiepoodle_test.go`
- **Shared POODLE helper:**
  - `vulnerabilities/poodleactive/poodleactive.go`, `vulnerabilities/poodleactive/poodleactive_test.go`
- **Integration tests:**
  - `integration_tests/support_checks_test.go`
  - `integration_tests/debianweakkey_test.go`
  - (and optional constant adoption in `integration_tests/ccs_test.go`, `integration_tests/clientreneg_test.go`, `integration_tests/heartbleed_test.go`, `integration_tests/opossum_test.go`, `integration_tests/poodle_active_test.go`, `integration_tests/robot_test.go`, `integration_tests/ticketbleed_test.go`)
- **Docs:**
  - `README.md`

---

## 5. Caller Usage Examples

### A. Uniform Scan Loop With One Shared Profile

```go
ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
defer cancel()

profile, err := tlsprofile.Build(ctx, "example.com", "443")
if err != nil {
	return err
}

checks := []struct {
	name    string
	checker result.ProfileChecker
}{
	{"beast", &beast.BEAST{}},
	{"ccs", &ccs.CCSInjection{}},
	{"clientreneg", &clientreneg.ClientInitiatedRenegotiation{}},
	{"crime", &crime.CRIME{}},
	{"debianweakkey", &debianweakkey.DebianWeakKey{}},
	{"drown", &drown.DROWN{}},
	{"freak", &freak.FREAK{}},
	{"goldendoodle", &goldendoodle.GOLDENDOODLE{}},
	{"heartbleed", &heartbleed.Heartbleed{}},
	{"logjam", &logjam.LOGJAM{}},
	{"poodlessl", &poodlessl.POODLESSL{}},
	{"poodletls", &poodletls.POODLETLS{}},
	{"rc4", &rc4.RC4{}},
	{"robot", &robot.ROBOT{}},
	{"sleepingpoodle", &sleepingpoodle.SleepingPOODLE{}},
	{"ticketbleed", &ticketbleed.Ticketbleed{}},
	{"zombiepoodle", &zombiepoodle.ZombiePOODLE{}},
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
```

### B. Consistent Custom Transport & Timeout Configuration

```go
dial := (&net.Dialer{Timeout: 5 * time.Second}).DialContext

hb := &heartbleed.Heartbleed{
	DialContext: dial,
	StartTLS:    customStartTLS,
	Timeout:     10 * time.Second,
}
z := &zombiepoodle.ZombiePOODLE{
	DialContext: dial,
	StartTLS:    customStartTLS,
	Timeout:     10 * time.Second,
}
r := &rc4.RC4{
	DialContext: dial,
	StartTLS:    customStartTLS,
	Timeout:     10 * time.Second,
}
```

### C. Accessing Check-Specific Metadata With Exported Constants

```go
d := &drown.DROWN{}
if err := d.CheckWithProfile(ctx, profile); err == nil && d.Signal == drown.SignalExportCipherRisk {
	fmt.Println("DROWN informational export cipher risk")
}

l := &logjam.LOGJAM{}
if err := l.CheckWithProfile(ctx, profile); err == nil && l.Status() == result.Vulnerable {
	fmt.Printf("LOGJAM signal=%s dhBits=%d\n", l.Signal, l.DHGroupBits)
}

cr := &clientreneg.ClientInitiatedRenegotiation{}
if err := cr.CheckWithProfile(ctx, profile); err == nil && cr.RenegotiationMode == clientreneg.ModeInsecureClientInitiated {
	fmt.Println("Insecure client-initiated renegotiation enabled")
}

op := &opossum.Opossum{}
if err := op.CheckContext(ctx, "example.com", "80"); err == nil && op.Signal == opossum.SignalHTTPTLSUpgrade {
	fmt.Printf("Opossum protocol=%s signal=%s\n", op.Protocol, op.Signal)
}

wk := &debianweakkey.DebianWeakKey{}
if err := wk.CheckWithProfile(ctx, profile); err == nil && wk.Signal == debianweakkey.SignalWeakKeyMatch {
	fmt.Printf("Weak %s-%d key detected\n", wk.KeyType, wk.KeySize)
}

hb := &heartbleed.Heartbleed{}
if err := hb.CheckWithProfile(ctx, profile); err == nil {
	fmt.Printf("Heartbleed=%s extensionEnabled=%v\n", hb.Status(), hb.ExtensionEnabled)
}
```

---

## 6. Pitfalls, Tradeoffs & Breaking-Change Notes

### Breaking Changes Within `v2`
Since this module stays on `v2` with a single known consumer, note these intentional breaks when updating callers:
1. **`CheckWithProfile` signature change** on 8 checks (`beast`, `crime`, `drown`, `freak`, `logjam`, `poodlessl`, `rc4`, `debianweakkey`): now requires `ctx context.Context` as the first argument.
2. **JSON tag changes:**
   - `drown.DROWN.Signal`: `json:"signal"` → `json:"signal,omitempty"` (omits empty string).
   - `heartbleed.Heartbleed.ExtensionEnabled`: `json:"extension"` → `json:"extensionEnabled"`.
3. **`nil` profile behavior:** `beast`, `drown`, `freak`, `logjam`, `poodlessl`, `rc4`, and the 4 `poodleactive`-backed checks now set `Vulnerable = result.Error` and return a non-nil error instead of silently returning `"no"`.

### Behavioral Pitfalls to Watch
- **`robot` cipher-suite short-circuit:** Never skip `robot`'s active probe purely because `profile.SupportedCipherSuites` contains no static RSA suite — `TLS_RSA_WITH_AES_256_CBC_SHA256` is not probed by Go's `crypto/tls` list in `tlsprofile`. Only short-circuit when TLS 1.0–1.2 are all unsupported or `profile.PublicKey()` is non-nil and not `*rsa.PublicKey`.
- **Standalone `CheckContext` performance:** Do **not** force `tlsprofile.Build` inside `CheckContext` for `debianweakkey`, `ticketbleed`, `clientreneg`, or `robot` when `ProfileBuilder == nil`; only invoke `ProfileBuilder` when the caller sets it explicitly.
- **`opossum` plaintext HTTP ports:** `opossum` tests HTTP `Upgrade: TLS/*` and raw STARTTLS desync. Plaintext ports like 80 cannot produce a `*tlsprofile.Profile`, so callers should invoke `opossum.CheckContext` directly for those endpoints.
- **Concurrent reuse:** Because config and result fields still live on the same struct, callers running concurrent scans must use one check struct instance per target/goroutine.

---

## 7. Verification Checklist

After implementing the refactor, run:

```bash
make quality
make security
make test-unit
cd integration_tests && go test -tags=integration -c ./...
```

All four commands must succeed (note: the last command compile-checks the integration test package without requiring Docker containers).
