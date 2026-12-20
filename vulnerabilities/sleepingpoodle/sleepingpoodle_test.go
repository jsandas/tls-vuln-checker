package sleepingpoodle

import (
	"context"
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestCheckVulnerableWhenTLSCBCSupported(t *testing.T) {
	old := profileBuilderFunc
	oldOracle := oracleProbeFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS12},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
			},
		}, nil
	}
	oracleProbeFunc = func(string, string) (bool, error) { return true, nil }
	t.Cleanup(func() { profileBuilderFunc = old })
	t.Cleanup(func() { oracleProbeFunc = oldOracle })

	var check SleepingPOODLE

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenTLSCBCUnsupported(t *testing.T) {
	old := profileBuilderFunc
	oldOracle := oracleProbeFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS13},
		}, nil
	}
	oracleProbeFunc = func(string, string) (bool, error) { return true, nil }
	t.Cleanup(func() { profileBuilderFunc = old })
	t.Cleanup(func() { oracleProbeFunc = oldOracle })

	var check SleepingPOODLE

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenOracleNotDetected(t *testing.T) {
	old := profileBuilderFunc
	oldOracle := oracleProbeFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS12},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
			},
		}, nil
	}
	oracleProbeFunc = func(string, string) (bool, error) { return false, nil }
	t.Cleanup(func() { profileBuilderFunc = old })
	t.Cleanup(func() { oracleProbeFunc = oldOracle })

	var check SleepingPOODLE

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
	oldOracle := oracleProbeFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return nil, errors.New("profile error")
	}
	oracleProbeFunc = func(string, string) (bool, error) { return true, nil }
	t.Cleanup(func() { profileBuilderFunc = old })
	t.Cleanup(func() { oracleProbeFunc = oldOracle })

	var check SleepingPOODLE

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected profiler error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckPropagatesOracleError(t *testing.T) {
	old := profileBuilderFunc
	oldOracle := oracleProbeFunc
	profileBuilderFunc = func(_ context.Context, _, _ string) (*tlsprofile.Profile, error) {
		return &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionTLS12},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
			},
		}, nil
	}
	oracleProbeFunc = func(string, string) (bool, error) { return false, errors.New("oracle error") }
	t.Cleanup(func() { profileBuilderFunc = old })
	t.Cleanup(func() { oracleProbeFunc = oldOracle })

	var check SleepingPOODLE

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected oracle probe error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}
