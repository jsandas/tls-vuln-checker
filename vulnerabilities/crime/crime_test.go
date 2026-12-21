package crime

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenCompressionSupported(t *testing.T) {
	t.Parallel()

	check := CRIME{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				CompressionSupported: true,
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

func TestCheckNotVulnerableWhenCompressionUnsupported(t *testing.T) {
	t.Parallel()

	check := CRIME{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions:         []uint16{ftls.VersionTLS10, ftls.VersionTLS12},
				CompressionProbedVersions: []uint16{ftls.VersionTLS10, ftls.VersionTLS12},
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

func TestCheckFailsWhenCompressionProbeMissing(t *testing.T) {
	t.Parallel()

	check := CRIME{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS10},
			}, nil
		},
	}

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected incomplete compression probe error")
	}

	if check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	t.Parallel()

	check := CRIME{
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

func TestCheckFailsWhenCompressionProbeIncomplete(t *testing.T) {
	t.Parallel()

	check := CRIME{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions:         []uint16{ftls.VersionTLS10, ftls.VersionTLS12},
				CompressionProbedVersions: []uint16{ftls.VersionTLS10},
			}, nil
		},
	}

	err := check.Check("example.com", "443")
	if err == nil || !strings.Contains(err.Error(), "compression probe incomplete") {
		t.Fatalf("expected incomplete compression probe error, got %v", err)
	}

	if check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenOnlyNonApplicableVersions(t *testing.T) {
	t.Parallel()

	check := CRIME{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionSSL20, ftls.VersionTLS13},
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

func TestCheckWithProfileNil(t *testing.T) {
	t.Parallel()

	var check CRIME
	if err := check.CheckWithProfile(nil); err == nil {
		t.Fatal("expected error for nil profile")
	}

	if check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}
}

func TestCountCompressionApplicableVersions(t *testing.T) {
	t.Parallel()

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

func TestCheckContextValidatesInput(t *testing.T) {
	t.Parallel()

	var check CRIME
	if err := check.CheckContext(context.Background(), "", "443"); err == nil {
		t.Fatal("expected validation error for empty host")
	}

	if check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}
}
