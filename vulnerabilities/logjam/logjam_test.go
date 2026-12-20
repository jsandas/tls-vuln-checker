package logjam

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenExportDHESupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				0x0301: {0x0014},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check LOGJAM

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenNoExportDHE(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				0x0303: {0x002F},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check LOGJAM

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

	var check LOGJAM

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckAllExportDHESuites(t *testing.T) {
	for _, suite := range exportDHESuites {
		old := profileBuilderFunc
		profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedCipherSuites: map[uint16][]uint16{
					0x0301: {suite},
				},
			}, nil
		}

		var check LOGJAM

		err := check.Check("example.com", "443")
		profileBuilderFunc = old
		if err != nil {
			t.Fatalf("unexpected error for suite 0x%04x: %v", suite, err)
		}

		if check.Vulnerable != vulnerable {
			t.Fatalf("expected vulnerable=%s for suite 0x%04x, got %s", vulnerable, suite, check.Vulnerable)
		}
	}
}

func TestBuildProfileValidatesInput(t *testing.T) {
	if _, err := buildProfile(context.Background(), "", "443"); err == nil {
		t.Fatal("expected validation error for empty host")
	}
}
