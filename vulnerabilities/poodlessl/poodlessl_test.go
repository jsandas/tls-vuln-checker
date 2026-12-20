package poodlessl

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL3AndCBCSupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionSSL30: {ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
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

func TestCheckWithProfileLegacyAndDHECBCSuites(t *testing.T) {
	suites := []uint16{
		ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,    // 0xc012
		ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5, // 0x0061
		ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA,    // 0x0062
		ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,      // 0x0016
		ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,       // 0x0033
		ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,       // 0x0039
	}

	for _, suite := range suites {
		var check POODLESSL
		profile := &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionSSL30: {suite},
			},
		}

		if err := check.CheckWithProfile(profile); err != nil {
			t.Fatalf("unexpected error for suite 0x%04x: %v", suite, err)
		}

		if check.Vulnerable != vulnerable {
			t.Fatalf("expected vulnerable=%s for suite 0x%04x, got %s", vulnerable, suite, check.Vulnerable)
		}
	}
}

func TestCheckContextPropagatesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var gotErr error
	old := profileBuilderFunc
	profileBuilderFunc = func(passedCtx context.Context, _, _ string) (*tlsprofile.Profile, error) {
		gotErr = passedCtx.Err()

		return &tlsprofile.Profile{}, nil
	}
	t.Cleanup(func() { profileBuilderFunc = old })

	var check POODLESSL
	if err := check.CheckContext(ctx, "example.com", "443"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("expected canceled context to be propagated, got %v", gotErr)
	}
}

func TestCheckNotVulnerableWhenSSL3Unsupported(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS11},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS11: {ftls.TLS_RSA_WITH_RC4_128_SHA},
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

func TestCheckNotVulnerableWhenNoCBCSuites(t *testing.T) {
	old := profileBuilderFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionSSL30: {ftls.TLS_RSA_WITH_RC4_128_SHA},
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
