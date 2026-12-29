package logjam

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenExportDHESupported(t *testing.T) {
	t.Parallel()

	check := LOGJAM{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS10: {ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA},
				},
			}, nil
		},
	}

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != result.Vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", result.Vulnerable, check.Vulnerable)
	}

	if check.Signal != SignalDHEExport {
		t.Fatalf("expected signal=%s, got %s", SignalDHEExport, check.Signal)
	}
}

func TestCheckWeakDHGroupSizes(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		bits       int
		wantVuln   string
		wantSignal string
	}{
		{name: "512-bit", bits: 512, wantVuln: result.Vulnerable, wantSignal: SignalWeakDH512},
		{name: "768-bit", bits: 768, wantVuln: result.Vulnerable, wantSignal: SignalWeakDH768},
		{name: "1024-bit", bits: 1024, wantVuln: result.Vulnerable, wantSignal: SignalWeakDH1024},
		{name: "2048-bit", bits: 2048, wantVuln: result.NotVulnerable, wantSignal: SignalNone},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var check LOGJAM
			err := check.CheckWithProfile(context.Background(), &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS12},
				DHGroupBits:       map[uint16]int{ftls.VersionTLS12: tc.bits},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if check.Vulnerable != tc.wantVuln {
				t.Fatalf("expected vulnerable=%s, got %s", tc.wantVuln, check.Vulnerable)
			}

			if check.Signal != tc.wantSignal {
				t.Fatalf("expected signal=%s, got %s", tc.wantSignal, check.Signal)
			}

			if check.DHGroupBits != tc.bits {
				t.Fatalf("expected DHGroupBits=%d, got %d", tc.bits, check.DHGroupBits)
			}
		})
	}
}

func TestCheckNotVulnerableWhenNoExportDHE(t *testing.T) {
	t.Parallel()

	check := LOGJAM{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
				},
			}, nil
		},
	}

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != result.NotVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", result.NotVulnerable, check.Vulnerable)
	}

	if check.Signal != SignalNone {
		t.Fatalf("expected signal=%s, got %s", SignalNone, check.Signal)
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	t.Parallel()

	check := LOGJAM{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return nil, errors.New("profile error")
		},
	}

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}
}

func TestCheckAllExportDHESuites(t *testing.T) {
	t.Parallel()

	for _, suite := range exportDHESuites {
		var check LOGJAM
		err := check.CheckWithProfile(context.Background(), &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS10: {suite},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error for suite 0x%04x: %v", suite, err)
		}

		if check.Vulnerable != result.Vulnerable {
			t.Fatalf("expected vulnerable=%s for suite 0x%04x, got %s", result.Vulnerable, suite, check.Vulnerable)
		}
	}
}

func TestCheckContextValidatesInput(t *testing.T) {
	t.Parallel()

	var check LOGJAM
	if err := check.CheckContext(context.Background(), "", "443"); err == nil {
		t.Fatal("expected validation error for empty host")
	}

	if check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}
}

func TestCheckWithProfileEdgeCasesAndResetAndTransport(t *testing.T) {
	t.Parallel()

	var check LOGJAM
	// Seed metadata then verify nil/canceled/reuse resets it.
	if err := check.CheckWithProfile(context.Background(), &tlsprofile.Profile{
		SupportedVersions: []uint16{ftls.VersionTLS12},
		DHGroupBits:       map[uint16]int{ftls.VersionTLS12: 768},
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if check.DHGroupBits != 768 || check.Signal != SignalWeakDH768 || check.Status() != result.Vulnerable {
		t.Fatalf("unexpected seeded state: %+v", check)
	}

	if err := check.CheckWithProfile(context.Background(), nil); err == nil || check.Status() != result.Error || check.Signal != SignalNone || check.DHGroupBits != 0 {
		t.Fatalf("expected reset error for nil profile, got err=%v state=%+v", err, check)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := check.CheckWithProfile(ctx, &tlsprofile.Profile{DHGroupBits: map[uint16]int{ftls.VersionTLS12: 512}}); !errors.Is(err, context.Canceled) || check.Status() != result.Error || check.Signal != SignalNone || check.DHGroupBits != 0 {
		t.Fatalf("expected context.Canceled reset, got err=%v state=%+v", err, check)
	}

	dialErr := errors.New("custom dial error")
	var called atomic.Bool
	transport := LOGJAM{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			called.Store(true)

			return nil, dialErr
		},
		Timeout: 2 * time.Second,
	}
	if err := transport.Check("example.com", "443"); !called.Load() || !errors.Is(err, dialErr) || transport.Status() != result.Error {
		t.Fatalf("expected custom dial error, got called=%v err=%v status=%s", called.Load(), err, transport.Status())
	}

	builderCalled := false
	guarded := LOGJAM{
		ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
			builderCalled = true

			return nil, errors.New("should not run")
		},
	}
	if err := guarded.CheckContext(context.Background(), "", "443"); err == nil || guarded.Status() != result.Error || guarded.Signal != SignalNone || builderCalled {
		t.Fatalf("expected empty host error without calling builder, got err=%v status=%s signal=%s called=%v", err, guarded.Status(), guarded.Signal, builderCalled)
	}
	if err := guarded.CheckContext(context.Background(), "example.com", ""); err == nil || guarded.Status() != result.Error || guarded.Signal != SignalNone || builderCalled {
		t.Fatalf("expected empty port error without calling builder, got err=%v status=%s signal=%s called=%v", err, guarded.Status(), guarded.Signal, builderCalled)
	}
	if err := guarded.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || guarded.Status() != result.Error || guarded.Signal != SignalNone || builderCalled {
		t.Fatalf("expected canceled error without calling builder, got err=%v status=%s signal=%s called=%v", err, guarded.Status(), guarded.Signal, builderCalled)
	}
}
