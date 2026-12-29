package poodletest

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

// WrapperChecker abstracts the four POODLE-family check structs for shared wrapper tests.
type WrapperChecker interface {
	result.ProfileChecker
	VulnerableField() string
}

// CBCProfile returns a minimal TLS 1.2 CBC profile for POODLE wrapper unit tests.
func CBCProfile() *tlsprofile.Profile {
	return &tlsprofile.Profile{
		Host:              "example.com",
		Port:              "443",
		SupportedVersions: []uint16{ftls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS12: {ftls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		},
	}
}

// RunWrapperSuite verifies kind dispatch, profile/context propagation, CBC gating, and error handling.
func RunWrapperSuite(
	t *testing.T,
	wantKind poodleactive.OracleKind,
	newChecker func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) WrapperChecker,
) {
	t.Helper()

	t.Run("uses_expected_kind_and_detects_vulnerability", func(t *testing.T) {
		t.Parallel()

		var gotKind poodleactive.OracleKind
		check := newChecker(
			func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
				return CBCProfile(), nil
			},
			func(_ context.Context, _, _ string, _ *tlsprofile.Profile, kind poodleactive.OracleKind) (bool, error) {
				gotKind = kind

				return true, nil
			},
		)

		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if gotKind != wantKind {
			t.Fatalf("expected kind %v, got %v", wantKind, gotKind)
		}

		if check.Status() != result.Vulnerable || check.VulnerableField() != result.Vulnerable {
			t.Fatalf("expected vulnerable=%s, got status=%s field=%s", result.Vulnerable, check.Status(), check.VulnerableField())
		}
	})

	t.Run("check_with_profile_and_context", func(t *testing.T) {
		t.Parallel()

		type ctxKey struct{}
		const marker = "probe-ctx"

		var gotMarker any
		check := newChecker(
			nil,
			func(ctx context.Context, _, _ string, _ *tlsprofile.Profile, kind poodleactive.OracleKind) (bool, error) {
				gotMarker = ctx.Value(ctxKey{})
				if kind != wantKind {
					return false, errors.New("unexpected oracle kind")
				}

				return false, nil
			},
		)

		ctx := context.WithValue(context.Background(), ctxKey{}, marker)
		if err := check.CheckWithProfile(ctx, CBCProfile()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if gotMarker != marker {
			t.Fatalf("expected context value %q to propagate, got %v", marker, gotMarker)
		}

		if check.Status() != result.NotVulnerable || check.VulnerableField() != result.NotVulnerable {
			t.Fatalf("expected vulnerable=%s, got status=%s field=%s", result.NotVulnerable, check.Status(), check.VulnerableField())
		}
	})

	t.Run("rejects_canceled_context_and_invalid_profile", func(t *testing.T) {
		t.Parallel()

		check := newChecker(
			nil,
			func(context.Context, string, string, *tlsprofile.Profile, poodleactive.OracleKind) (bool, error) {
				t.Fatal("oracle probe must not be called")

				return false, nil
			},
		)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if err := check.CheckWithProfile(ctx, CBCProfile()); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}

		if err := check.CheckWithProfile(context.Background(), nil); err == nil {
			t.Fatal("expected error for nil profile")
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}

		if err := check.CheckWithProfile(context.Background(), &tlsprofile.Profile{Port: "443"}); err == nil {
			t.Fatal("expected error for empty host")
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}

		if err := check.CheckWithProfile(context.Background(), &tlsprofile.Profile{Host: "example.com"}); err == nil {
			t.Fatal("expected error for empty port")
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}
	})

	t.Run("not_vulnerable_without_tls_cbc", func(t *testing.T) {
		t.Parallel()

		called := false
		check := newChecker(
			func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
				return &tlsprofile.Profile{
					Host:              "example.com",
					Port:              "443",
					SupportedVersions: []uint16{ftls.VersionTLS13},
				}, nil
			},
			func(context.Context, string, string, *tlsprofile.Profile, poodleactive.OracleKind) (bool, error) {
				called = true

				return true, nil
			},
		)

		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if called {
			t.Fatal("expected oracle probe to be skipped when TLS CBC is unsupported")
		}

		if check.Status() != result.NotVulnerable {
			t.Fatalf("expected vulnerable=%s, got %s", result.NotVulnerable, check.Status())
		}
	})

	t.Run("propagates_profiler_error", func(t *testing.T) {
		t.Parallel()

		check := newChecker(
			func(context.Context, string, string) (*tlsprofile.Profile, error) {
				return nil, errors.New("profile error")
			},
			nil,
		)

		if err := check.CheckContext(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected profiler error")
		}

		if check.Status() != result.Error {
			t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Status())
		}
	})

	t.Run("propagates_oracle_error", func(t *testing.T) {
		t.Parallel()

		check := newChecker(
			func(context.Context, string, string) (*tlsprofile.Profile, error) {
				return CBCProfile(), nil
			},
			func(context.Context, string, string, *tlsprofile.Profile, poodleactive.OracleKind) (bool, error) {
				return false, errors.New("oracle error")
			},
		)

		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected oracle error")
		}

		if check.Status() != result.Error {
			t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Status())
		}
	})
}

// RunTransportSuite verifies DialContext/StartTLS/Timeout fallback wiring and single Check timeout.
func RunTransportSuite(
	t *testing.T,
	newChecker func(dial result.DialFunc, startTLS result.StartTLSFunc, timeout time.Duration, pb poodleactive.ProfileBuilderFunc) WrapperChecker,
) {
	t.Helper()

	t.Run("check_applies_single_overall_timeout", func(t *testing.T) {
		t.Parallel()

		wantTimeout := 250 * time.Millisecond
		var hasDeadline bool
		var remaining time.Duration

		check := newChecker(nil, nil, wantTimeout, func(ctx context.Context, _, _ string) (*tlsprofile.Profile, error) {
			dl, ok := ctx.Deadline()
			hasDeadline = ok
			remaining = time.Until(dl)

			return nil, errors.New("stop")
		})

		_ = check.Check("example.com", "443")
		if !hasDeadline {
			t.Fatal("expected Check to set a context deadline")
		}
		if remaining > wantTimeout+100*time.Millisecond || remaining <= 0 {
			t.Fatalf("expected remaining deadline near %v, got %v", wantTimeout, remaining)
		}
	})

	t.Run("wires_dial_context_into_fallback_prober", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("custom dial error")
		var dialCalled atomic.Bool
		check := newChecker(
			func(context.Context, string, string) (net.Conn, error) {
				dialCalled.Store(true)

				return nil, dialErr
			},
			func(context.Context, net.Conn, string) error {
				return nil
			},
			2*time.Second,
			nil,
		)

		err := check.CheckWithProfile(context.Background(), CBCProfile())
		if !dialCalled.Load() {
			t.Fatal("expected custom DialContext to be used by fallback Prober")
		}
		if !errors.Is(err, dialErr) {
			t.Fatalf("expected %v, got %v", dialErr, err)
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}
	})

	t.Run("wires_dial_context_into_fallback_profiler", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("custom profiler dial error")
		var dialCalled atomic.Bool
		check := newChecker(
			func(context.Context, string, string) (net.Conn, error) {
				dialCalled.Store(true)

				return nil, dialErr
			},
			func(context.Context, net.Conn, string) error {
				return nil
			},
			2*time.Second,
			nil,
		)

		err := check.CheckContext(context.Background(), "example.com", "443")
		if !dialCalled.Load() {
			t.Fatal("expected custom DialContext to be used by fallback Profiler")
		}
		if !errors.Is(err, dialErr) {
			t.Fatalf("expected %v, got %v", dialErr, err)
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}
	})

	t.Run("wires_starttls_into_fallback_prober", func(t *testing.T) {
		t.Parallel()

		startTLSErr := errors.New("custom starttls error")
		var startTLSCalled atomic.Bool
		check := newChecker(
			func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{}, nil
			},
			func(context.Context, net.Conn, string) error {
				startTLSCalled.Store(true)

				return startTLSErr
			},
			2*time.Second,
			nil,
		)

		err := check.CheckWithProfile(context.Background(), CBCProfile())
		if !startTLSCalled.Load() {
			t.Fatal("expected custom StartTLS to be used by fallback Prober")
		}
		if !errors.Is(err, startTLSErr) {
			t.Fatalf("expected %v, got %v", startTLSErr, err)
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}
	})

	t.Run("wires_starttls_into_fallback_profiler", func(t *testing.T) {
		t.Parallel()

		startTLSErr := errors.New("custom profiler starttls error")
		var startTLSCalled atomic.Bool
		check := newChecker(
			func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{}, nil
			},
			func(context.Context, net.Conn, string) error {
				startTLSCalled.Store(true)

				return startTLSErr
			},
			2*time.Second,
			nil,
		)

		err := check.CheckContext(context.Background(), "example.com", "443")
		if !startTLSCalled.Load() {
			t.Fatal("expected custom StartTLS to be used by fallback Profiler")
		}
		if !errors.Is(err, startTLSErr) {
			t.Fatalf("expected %v, got %v", startTLSErr, err)
		}
		if check.Status() != result.Error {
			t.Fatalf("expected status=%s, got %s", result.Error, check.Status())
		}
	})
}
