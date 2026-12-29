package freak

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

func TestCheckVulnerableWhenExportRSASupported(t *testing.T) {
	t.Parallel()

	check := FREAK{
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

	if check.Vulnerable != result.Vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", result.Vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenNoExportRSA(t *testing.T) {
	t.Parallel()

	check := FREAK{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS13: {ftls.TLS_AES_128_GCM_SHA256},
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

	check := FREAK{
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

	var check FREAK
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
	transport := FREAK{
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
	guarded := FREAK{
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
