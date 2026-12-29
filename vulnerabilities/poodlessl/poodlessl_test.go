package poodlessl

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL3AndCBCSupported(t *testing.T) {
	t.Parallel()

	check := POODLESSL{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionSSL30},
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionSSL30: {ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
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

func TestCheckWithProfileLegacyAndDHECBCSuites(t *testing.T) {
	t.Parallel()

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

		if err := check.CheckWithProfile(context.Background(), profile); err != nil {
			t.Fatalf("unexpected error for suite 0x%04x: %v", suite, err)
		}

		if check.Vulnerable != result.Vulnerable {
			t.Fatalf("expected vulnerable=%s for suite 0x%04x, got %s", result.Vulnerable, suite, check.Vulnerable)
		}
	}
}

func TestCheckContextPropagatesContext(t *testing.T) {
	t.Parallel()

	type ctxKey struct{}
	ctx := context.WithValue(context.Background(), ctxKey{}, "marker")

	var gotVal any
	check := POODLESSL{
		ProfileBuilder: func(passedCtx context.Context, _, _ string) (*tlsprofile.Profile, error) {
			gotVal = passedCtx.Value(ctxKey{})

			return &tlsprofile.Profile{}, nil
		},
	}

	err := check.CheckContext(ctx, "example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Status() != result.NotVulnerable {
		t.Fatalf("expected status=%s, got %s", result.NotVulnerable, check.Status())
	}

	if gotVal != "marker" {
		t.Fatalf("expected context value to be propagated, got %v", gotVal)
	}
}

func TestCheckNotVulnerableWhenSSL3Unsupported(t *testing.T) {
	t.Parallel()

	check := POODLESSL{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS11},
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS11: {ftls.TLS_RSA_WITH_RC4_128_SHA},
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

func TestCheckNotVulnerableWhenNoCBCSuites(t *testing.T) {
	t.Parallel()

	check := POODLESSL{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionSSL30},
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionSSL30: {ftls.TLS_RSA_WITH_RC4_128_SHA},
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

func TestCheckPropagatesProfilerError(t *testing.T) {
	t.Parallel()

	check := POODLESSL{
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

func TestCheckWithProfileNilAndCanceledAndTransport(t *testing.T) {
	t.Parallel()

	var check POODLESSL
	if err := check.CheckWithProfile(context.Background(), nil); err == nil || check.Status() != result.Error {
		t.Fatalf("expected error for nil profile, got err=%v status=%s", err, check.Status())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := check.CheckWithProfile(ctx, &tlsprofile.Profile{}); !errors.Is(err, context.Canceled) || check.Status() != result.Error {
		t.Fatalf("expected context.Canceled, got err=%v status=%s", err, check.Status())
	}

	dialErr := errors.New("custom dial error")
	var called atomic.Bool
	transport := POODLESSL{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			called.Store(true)

			return nil, dialErr
		},
		Timeout: 2 * time.Second,
	}
	if err := transport.Check("example.com", "443"); !called.Load() || !errors.Is(err, dialErr) || transport.Status() != result.Error {
		t.Fatalf("expected custom dial error, got called=%v err=%v status=%s", called.Load(), err, transport.Status())
	}

	builderCalled := false
	guarded := POODLESSL{
		ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
			builderCalled = true

			return nil, errors.New("should not run")
		},
	}
	if err := guarded.CheckContext(context.Background(), "", "443"); err == nil || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected empty host error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
	}
	if err := guarded.CheckContext(context.Background(), "example.com", ""); err == nil || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected empty port error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
	}
	if err := guarded.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected canceled error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
	}
}
