package poodlessl

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL3AndCBCSupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{tlsprofile.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				tlsprofile.VersionSSL30: {0x000A},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check POODLESSL

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenSSL3Unsupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{0x0301},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check POODLESSL

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenNoCBCSuites(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{tlsprofile.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				tlsprofile.VersionSSL30: {0x0005},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check POODLESSL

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

	var check POODLESSL

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}
