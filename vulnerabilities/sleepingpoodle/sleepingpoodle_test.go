package sleepingpoodle

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func cbcProfile() *tlsprofile.Profile {
	return &tlsprofile.Profile{
		Host:              "example.com",
		Port:              "443",
		SupportedVersions: []uint16{ftls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS12: {ftls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		},
	}
}

func TestCheckUsesSleepingPOODLEKindAndDetectsVulnerability(t *testing.T) {
	oldBuilder := profileBuilderFunc
	oldOracle := oracleProbeFunc
	var gotKind poodleactive.OracleKind

	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return cbcProfile(), nil
	}
	oracleProbeFunc = func(_ context.Context, _, _ string, _ *tlsprofile.Profile, kind poodleactive.OracleKind) (bool, error) {
		gotKind = kind

		return true, nil
	}
	t.Cleanup(func() {
		profileBuilderFunc = oldBuilder
		oracleProbeFunc = oldOracle
	})

	var check SleepingPOODLE
	if err := check.Check("example.com", "443"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if gotKind != poodleactive.KindSleepingPOODLE {
		t.Fatalf("expected kind %v, got %v", poodleactive.KindSleepingPOODLE, gotKind)
	}

	if check.Vulnerable != poodleactive.ResultVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultVulnerable, check.Vulnerable)
	}
}

func TestCheckWithProfileAndContext(t *testing.T) {
	oldOracle := oracleProbeFunc
	var gotCtxErr error
	oracleProbeFunc = func(ctx context.Context, _, _ string, _ *tlsprofile.Profile, kind poodleactive.OracleKind) (bool, error) {
		gotCtxErr = ctx.Err()
		if kind != poodleactive.KindSleepingPOODLE {
			return false, errors.New("unexpected oracle kind")
		}

		return false, nil
	}
	t.Cleanup(func() { oracleProbeFunc = oldOracle })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var check SleepingPOODLE
	if err := check.CheckWithProfile(ctx, cbcProfile()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !errors.Is(gotCtxErr, context.Canceled) {
		t.Fatalf("expected canceled context to propagate, got %v", gotCtxErr)
	}

	if check.Vulnerable != poodleactive.ResultNotVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultNotVulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWithoutTLSCBC(t *testing.T) {
	oldBuilder := profileBuilderFunc
	oldOracle := oracleProbeFunc
	called := false

	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{SupportedVersions: []uint16{ftls.VersionTLS13}}, nil
	}
	oracleProbeFunc = func(context.Context, string, string, *tlsprofile.Profile, poodleactive.OracleKind) (bool, error) {
		called = true

		return true, nil
	}
	t.Cleanup(func() {
		profileBuilderFunc = oldBuilder
		oracleProbeFunc = oldOracle
	})

	var check SleepingPOODLE
	if err := check.Check("example.com", "443"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if called {
		t.Fatal("expected oracle probe to be skipped when TLS CBC is unsupported")
	}

	if check.Vulnerable != poodleactive.ResultNotVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultNotVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesErrors(t *testing.T) {
	t.Run("profiler error", func(t *testing.T) {
		oldBuilder := profileBuilderFunc
		profileBuilderFunc = func(context.Context, string, string) (*tlsprofile.Profile, error) {
			return nil, errors.New("profile error")
		}
		t.Cleanup(func() { profileBuilderFunc = oldBuilder })

		var check SleepingPOODLE
		if err := check.CheckContext(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected profiler error")
		}

		if check.Vulnerable != poodleactive.ResultError {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultError, check.Vulnerable)
		}
	})

	t.Run("oracle error", func(t *testing.T) {
		oldBuilder := profileBuilderFunc
		oldOracle := oracleProbeFunc
		profileBuilderFunc = func(context.Context, string, string) (*tlsprofile.Profile, error) {
			return cbcProfile(), nil
		}
		oracleProbeFunc = func(context.Context, string, string, *tlsprofile.Profile, poodleactive.OracleKind) (bool, error) {
			return false, errors.New("oracle error")
		}
		t.Cleanup(func() {
			profileBuilderFunc = oldBuilder
			oracleProbeFunc = oldOracle
		})

		var check SleepingPOODLE
		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected oracle error")
		}

		if check.Vulnerable != poodleactive.ResultError {
			t.Fatalf("expected vulnerable=%s, got %s", poodleactive.ResultError, check.Vulnerable)
		}
	})
}
