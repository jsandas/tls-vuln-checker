package logjam

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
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

	if check.Signal != signalDHEExport {
		t.Fatalf("expected signal=%s, got %s", signalDHEExport, check.Signal)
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
		{name: "512-bit", bits: 512, wantVuln: result.Vulnerable, wantSignal: signalWeakDH512},
		{name: "768-bit", bits: 768, wantVuln: result.Vulnerable, wantSignal: signalWeakDH768},
		{name: "1024-bit", bits: 1024, wantVuln: result.Vulnerable, wantSignal: signalWeakDH1024},
		{name: "2048-bit", bits: 2048, wantVuln: result.NotVulnerable, wantSignal: signalNone},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var check LOGJAM
			err := check.CheckWithProfile(&tlsprofile.Profile{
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

	if check.Signal != signalNone {
		t.Fatalf("expected signal=%s, got %s", signalNone, check.Signal)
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
		err := check.CheckWithProfile(&tlsprofile.Profile{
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
