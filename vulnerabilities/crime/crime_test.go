package crime

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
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
	if err := check.CheckWithProfile(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil profile")
	}

	if check.Status() != result.Error || check.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, check.Vulnerable)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := check.CheckWithProfile(ctx, &tlsprofile.Profile{CompressionSupported: true}); !errors.Is(err, context.Canceled) || check.Status() != result.Error {
		t.Fatalf("expected context.Canceled, got err=%v status=%s", err, check.Status())
	}
}

func TestCheckTransportWiring(t *testing.T) {
	t.Parallel()

	dialErr := errors.New("custom dial error")
	var called atomic.Bool
	check := CRIME{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			called.Store(true)

			return nil, dialErr
		},
		Timeout: 2 * time.Second,
	}

	err := check.Check("example.com", "443")
	if !called.Load() || !errors.Is(err, dialErr) || check.Status() != result.Error {
		t.Fatalf("expected custom dial error, got called=%v err=%v status=%s", called.Load(), err, check.Status())
	}

	builderCalled := false
	guarded := CRIME{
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
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := guarded.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected canceled error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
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
