package beast

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenTLS10AndCBCSupported(t *testing.T) {
	t.Parallel()

	check := BEAST{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{tls.VersionTLS10},
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS10: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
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
}

func TestCheckNotVulnerableWhenTLS10Unsupported(t *testing.T) {
	t.Parallel()

	check := BEAST{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS12},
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
}

func TestCheckNotVulnerableWhenNoCBCSuite(t *testing.T) {
	t.Parallel()

	check := BEAST{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS10},
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS10: {ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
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
}

func TestCheckVulnerableWhenSSL30AndLegacyCBCSupported(t *testing.T) {
	t.Parallel()

	var check BEAST

	for _, suite := range []uint16{0x0008, 0x0009, 0x0061, 0x0062, 0xC012} {
		err := check.CheckWithProfile(&tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionSSL30: {suite},
			},
		})
		if err != nil {
			t.Fatalf("unexpected error for suite 0x%04x: %v", suite, err)
		}

		if check.Vulnerable != result.Vulnerable {
			t.Fatalf("expected vulnerable=%s for SSLv3 suite 0x%04x, got %s", result.Vulnerable, suite, check.Vulnerable)
		}
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	t.Parallel()

	check := BEAST{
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
