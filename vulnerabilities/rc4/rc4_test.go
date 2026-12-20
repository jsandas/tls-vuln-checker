package rc4

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenRC4SuiteSupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS10: {ftls.TLS_RSA_WITH_RC4_128_SHA},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check RC4

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenRC4Unsupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS13: {ftls.TLS_AES_128_GCM_SHA256},
			},
		}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check RC4

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckVulnerableWhenExportOrSSLv2RC4Supported(t *testing.T) {
	var check RC4

	err := check.CheckWithProfile(&tlsprofile.Profile{
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS10: {ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s for export RC4, got %s", vulnerable, check.Vulnerable)
	}

	err = check.CheckWithProfile(&tlsprofile.Profile{
		SupportedVersions: []uint16{ftls.VersionSSL20},
		SSLv2CipherSuites: []uint32{ftls.SSL2_RC4_128_WITH_MD5},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s for SSLv2 RC4, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return nil, errors.New("profile error")
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check RC4

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}
