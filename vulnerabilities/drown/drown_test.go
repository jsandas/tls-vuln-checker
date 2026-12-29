package drown

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenSSL2Supported(t *testing.T) {
	t.Parallel()

	check := DROWN{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionSSL20},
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

	if check.Signal != SignalSSLv2Supported {
		t.Fatalf("expected signal=%s, got %s", SignalSSLv2Supported, check.Signal)
	}
}

func TestCheckNotVulnerableWhenOnlyExportCipherSupported(t *testing.T) {
	t.Parallel()

	check := DROWN{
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

	if check.Vulnerable != result.NotVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", result.NotVulnerable, check.Vulnerable)
	}

	if check.Signal != SignalExportCipherRisk {
		t.Fatalf("expected signal=%s, got %s", SignalExportCipherRisk, check.Signal)
	}
}

func TestCheckNotVulnerableWhenNoSignals(t *testing.T) {
	t.Parallel()

	check := DROWN{
		ProfileBuilder: func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
			return &tlsprofile.Profile{
				SupportedVersions: []uint16{ftls.VersionTLS13},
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

	if check.Signal != SignalNone {
		t.Fatalf("expected signal=%s, got %s", SignalNone, check.Signal)
	}
}

func TestCheckPropagatesProfilerError(t *testing.T) {
	t.Parallel()

	check := DROWN{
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

	if check.Signal != SignalNone {
		t.Fatalf("expected signal=%s, got %s", SignalNone, check.Signal)
	}
}

func TestCheckWithProfileEdgeCasesAndJSON(t *testing.T) {
	t.Parallel()

	var check DROWN
	if err := check.CheckWithProfile(context.Background(), nil); err == nil || check.Status() != result.Error || check.Signal != SignalNone {
		t.Fatalf("expected error for nil profile, got err=%v status=%s signal=%s", err, check.Status(), check.Signal)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := check.CheckWithProfile(ctx, &tlsprofile.Profile{SupportedVersions: []uint16{ftls.VersionSSL20}}); !errors.Is(err, context.Canceled) || check.Status() != result.Error || check.Signal != SignalNone {
		t.Fatalf("expected context.Canceled, got err=%v status=%s signal=%s", err, check.Status(), check.Signal)
	}

	// JSON omits empty signal due to omitempty tag.
	empty := DROWN{Vulnerable: result.NotVulnerable}
	raw, err := json.Marshal(empty)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if _, exists := m["signal"]; exists {
		t.Fatalf("expected empty signal to be omitted in JSON, got %s", string(raw))
	}

	// Struct reuse resets signal.
	_ = check.CheckWithProfile(context.Background(), &tlsprofile.Profile{SupportedVersions: []uint16{ftls.VersionSSL20}})
	if check.Signal != SignalSSLv2Supported {
		t.Fatalf("expected %s, got %s", SignalSSLv2Supported, check.Signal)
	}
	_ = check.CheckWithProfile(context.Background(), &tlsprofile.Profile{SupportedVersions: []uint16{ftls.VersionTLS13}})
	if check.Status() != result.NotVulnerable || check.Signal != SignalNone {
		t.Fatalf("expected reset to not vulnerable/none, got status=%s signal=%s", check.Status(), check.Signal)
	}
}

func TestCheckTransportWiring(t *testing.T) {
	t.Parallel()

	dialErr := errors.New("custom dial error")
	var called atomic.Bool
	check := DROWN{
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
	guarded := DROWN{
		ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
			builderCalled = true

			return nil, errors.New("should not run")
		},
	}
	if err := guarded.CheckContext(context.Background(), "", "443"); err == nil || guarded.Status() != result.Error || guarded.Signal != SignalNone || builderCalled {
		t.Fatalf("expected empty host error without calling builder, got err=%v status=%s signal=%s called=%v", err, guarded.Status(), guarded.Signal, builderCalled)
	}
	if err := guarded.CheckContext(context.Background(), "example.com", ""); err == nil || guarded.Status() != result.Error || guarded.Signal != SignalNone || builderCalled {
		t.Fatalf("expected empty port error without calling builder, got err=%v status=%s signal=%s called=%v", err, guarded.Status(), guarded.Signal, builderCalled)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := guarded.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || guarded.Status() != result.Error || guarded.Signal != SignalNone || builderCalled {
		t.Fatalf("expected canceled error without calling builder, got err=%v status=%s signal=%s called=%v", err, guarded.Status(), guarded.Signal, builderCalled)
	}
}
