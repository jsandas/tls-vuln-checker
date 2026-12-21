package poodletest

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

// WrapperChecker abstracts the four POODLE-family check structs for shared wrapper tests.
type WrapperChecker interface {
	Check(host, port string) error
	CheckContext(ctx context.Context, host, port string) error
	CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error
	Result() string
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

		if check.Result() != poodleactive.ResultVulnerable {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultVulnerable, check.Result())
		}
	})

	t.Run("check_with_profile_and_context", func(t *testing.T) {
		t.Parallel()

		var gotCtxErr error
		check := newChecker(
			nil,
			func(ctx context.Context, _, _ string, _ *tlsprofile.Profile, kind poodleactive.OracleKind) (bool, error) {
				gotCtxErr = ctx.Err()
				if kind != wantKind {
					return false, errors.New("unexpected oracle kind")
				}

				return false, nil
			},
		)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if err := check.CheckWithProfile(ctx, CBCProfile()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !errors.Is(gotCtxErr, context.Canceled) {
			t.Fatalf("expected canceled context to propagate, got %v", gotCtxErr)
		}

		if check.Result() != poodleactive.ResultNotVulnerable {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultNotVulnerable, check.Result())
		}
	})

	t.Run("not_vulnerable_without_tls_cbc", func(t *testing.T) {
		t.Parallel()

		called := false
		check := newChecker(
			func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
				return &tlsprofile.Profile{SupportedVersions: []uint16{ftls.VersionTLS13}}, nil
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

		if check.Result() != poodleactive.ResultNotVulnerable {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultNotVulnerable, check.Result())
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

		if check.Result() != poodleactive.ResultError {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultError, check.Result())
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

		if check.Result() != poodleactive.ResultError {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultError, check.Result())
		}
	})
}
