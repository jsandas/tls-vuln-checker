package drown

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL2Supported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{tlsprofile.VersionSSL20},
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
}

func TestCheckVulnerableWhenExportCipherSupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				0x0301: {0x0003},
			},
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
}

func TestCheckNotVulnerableWhenNoSignals(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{0x0303},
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
}
