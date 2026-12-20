package crime

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenCompressionSupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			CompressionSupported: true,
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check CRIME

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenCompressionUnsupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions:         []uint16{ftls.VersionTLS10, ftls.VersionTLS12},
			CompressionProbedVersions: []uint16{ftls.VersionTLS10, ftls.VersionTLS12},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check CRIME

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckFailsWhenCompressionProbeMissing(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS10},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check CRIME

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected incomplete compression probe error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return nil, errors.New("profile error")
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check CRIME

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckFailsWhenCompressionProbeIncomplete(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions:         []uint16{ftls.VersionTLS10, ftls.VersionTLS12},
			CompressionProbedVersions: []uint16{ftls.VersionTLS10},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check CRIME

	err := check.Check("example.com", "443")
	if err == nil || !strings.Contains(err.Error(), "compression probe incomplete") {
		t.Fatalf("expected incomplete compression probe error, got %v", err)
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenOnlyNonApplicableVersions(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL20, ftls.VersionTLS13},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check CRIME

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCountCompressionApplicableVersions(t *testing.T) {
	versions := []uint16{
		ftls.VersionSSL20,
		ftls.VersionSSL30,
		ftls.VersionTLS10,
		ftls.VersionTLS11,
		ftls.VersionTLS12,
		ftls.VersionTLS13,
	}

	if got := countCompressionApplicableVersions(versions); got != 4 {
		t.Fatalf("expected 4 applicable versions, got %d", got)
	}
}

func TestBuildProfileValidatesInput(t *testing.T) {
	if _, err := buildProfile(context.Background(), "", "443"); err == nil {
		t.Fatal("expected validation error for empty host")
	}
}
