package drown

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL2Supported(t *testing.T) {
	t.Parallel()

	check := DROWN{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionSSL20},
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

	if check.Signal != signalSSLv2Supported {
		t.Fatalf("expected signal=%s, got %s", signalSSLv2Supported, check.Signal)
	}
}

func TestCheckNotVulnerableWhenOnlyExportCipherSupported(t *testing.T) {
	t.Parallel()

	check := DROWN{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS10: {ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5},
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

	if check.Signal != signalExportCipherRisk {
		t.Fatalf("expected signal=%s, got %s", signalExportCipherRisk, check.Signal)
	}
}

func TestCheckNotVulnerableWhenNoSignals(t *testing.T) {
	t.Parallel()

	check := DROWN{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS13},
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

	check := DROWN{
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

	if check.Signal != signalNone {
		t.Fatalf("expected signal=%s, got %s", signalNone, check.Signal)
	}
}
