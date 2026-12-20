package drown

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL2Supported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL20},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check DROWN

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}

	if check.Signal != signalSSLv2Supported {
		t.Fatalf("expected signal=%s, got %s", signalSSLv2Supported, check.Signal)
	}
}

func TestCheckNotVulnerableWhenOnlyExportCipherSupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS10: {ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check DROWN

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}

	if check.Signal != signalExportCipherRisk {
		t.Fatalf("expected signal=%s, got %s", signalExportCipherRisk, check.Signal)
	}
}

func TestCheckNotVulnerableWhenNoSignals(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS13},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check DROWN

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}

	if check.Signal != signalNone {
		t.Fatalf("expected signal=%s, got %s", signalNone, check.Signal)
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return nil, errors.New("profile error")
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check DROWN

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}

	if check.Signal != signalNone {
		t.Fatalf("expected signal=%s, got %s", signalNone, check.Signal)
	}
}
