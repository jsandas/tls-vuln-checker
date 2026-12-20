package tlsprofile

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"
	tlssim "github.com/jsandas/tls-simulator/simulator"
)

func TestBuildValidatesInputs(t *testing.T) {
	p := NewProfiler()

	_, err := p.Build(nil, "127.0.0.1", "443") //nolint:staticcheck // SA1012 this is intentionally passing a nil context to test validation
	if err == nil {
		t.Fatal("expected error for nil context")
	}

	_, err = p.Build(context.Background(), "", "443")
	if err == nil {
		t.Fatal("expected error for empty host")
	}

	_, err = p.Build(context.Background(), "127.0.0.1", "")
	if err == nil {
		t.Fatal("expected error for empty port")
	}
}

func TestBuildDetectsTLS12Server(t *testing.T) {
	stubSimulatorError(t)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to parse test server address: %v", err)
	}

	p := NewProfiler()
	profile, err := p.Build(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	if !slices.Contains(profile.SupportedVersions, tls.VersionTLS12) {
		t.Fatalf("expected TLS 1.2 to be supported, got: %v", profile.SupportedVersions)
	}

	if slices.Contains(profile.SupportedVersions, tls.VersionTLS13) {
		t.Fatalf("expected TLS 1.3 to be unsupported, got: %v", profile.SupportedVersions)
	}

	suites := profile.SupportedCipherSuites[tls.VersionTLS12]
	if len(suites) == 0 {
		t.Fatalf("expected at least one TLS 1.2 cipher suite, got none")
	}
}

func TestBuildHandlesStartTLSError(t *testing.T) {
	stubSimulatorError(t)

	old := startTLSFunc
	startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error {
		return errors.New("starttls-failure")
	}
	t.Cleanup(func() { startTLSFunc = old })

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("failed to parse test server address: %v", err)
	}

	p := NewProfiler()
	profile, err := p.Build(context.Background(), host, port)
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	if len(profile.SupportedVersions) != 0 {
		t.Fatalf("expected no supported versions when starttls fails, got: %v", profile.SupportedVersions)
	}

	if len(profile.VersionProbeErrors) == 0 {
		t.Fatalf("expected version probe errors when starttls fails")
	}
}

func TestBuildMergesSimulatorProbeData(t *testing.T) {
	oldStartTLS := startTLSFunc
	startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error {
		return errors.New("force go probe failure")
	}
	t.Cleanup(func() { startTLSFunc = oldStartTLS })

	oldSimulator := performSimulatorHandshakeFunc
	oldSSLv2Simulator := performSimulatorSSLv2HandshakeFunc
	performSimulatorHandshakeFunc = func(
		protocolVer uint16,
		ciphers []uint16,
		_ []ftls.CurveID,
		_ string,
	) (*tlssim.TLSHandshakeResult, error) {
		if len(ciphers) == 0 && protocolVer == tls.VersionTLS10 {
			return &tlssim.TLSHandshakeResult{Protocol: int(tls.VersionTLS10)}, nil
		}

		if len(ciphers) == 1 && protocolVer == tls.VersionTLS10 && ciphers[0] == 0x0005 {
			return &tlssim.TLSHandshakeResult{
				Protocol: int(tls.VersionTLS10),
				Cipher:   0x0005,
			}, nil
		}

		return nil, errors.New("unsupported probe")
	}
	performSimulatorSSLv2HandshakeFunc = func([]uint32, string) (*tlssim.SSLv2HandshakeResult, error) {
		return nil, errors.New("unsupported sslv2 probe")
	}
	t.Cleanup(func() { performSimulatorHandshakeFunc = oldSimulator })
	t.Cleanup(func() { performSimulatorSSLv2HandshakeFunc = oldSSLv2Simulator })

	p := NewProfiler()
	profile, err := p.Build(context.Background(), "127.0.0.1", "443")
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	if !profile.SupportsVersion(tls.VersionTLS10) {
		t.Fatalf("expected TLS 1.0 support from simulator probe, got: %v", profile.SupportedVersions)
	}

	if !profile.SupportsCipherSuite(0x0005) {
		t.Fatalf("expected RC4 suite support from simulator probe, got: %v", profile.SupportedCipherSuites)
	}
}

func TestBuildMergesSimulatorSSLv2Support(t *testing.T) {
	oldStartTLS := startTLSFunc
	startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error {
		return errors.New("force go probe failure")
	}
	t.Cleanup(func() { startTLSFunc = oldStartTLS })

	oldSimulator := performSimulatorHandshakeFunc
	oldSSLv2Simulator := performSimulatorSSLv2HandshakeFunc
	performSimulatorHandshakeFunc = func(
		_ uint16,
		_ []uint16,
		_ []ftls.CurveID,
		_ string,
	) (*tlssim.TLSHandshakeResult, error) {
		return nil, errors.New("unsupported tls probe")
	}
	performSimulatorSSLv2HandshakeFunc = func([]uint32, string) (*tlssim.SSLv2HandshakeResult, error) {
		return &tlssim.SSLv2HandshakeResult{Protocol: int(VersionSSL20)}, nil
	}
	t.Cleanup(func() { performSimulatorHandshakeFunc = oldSimulator })
	t.Cleanup(func() { performSimulatorSSLv2HandshakeFunc = oldSSLv2Simulator })

	p := NewProfiler()
	profile, err := p.Build(context.Background(), "127.0.0.1", "443")
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	if !profile.SupportsVersion(VersionSSL20) {
		t.Fatalf("expected SSLv2 support from simulator probe, got: %v", profile.SupportedVersions)
	}
}

func TestProfileHelpers(t *testing.T) {
	p := &Profile{
		SupportedVersions: []uint16{tls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			tls.VersionTLS12: {tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		},
	}

	if !p.SupportsVersion(tls.VersionTLS12) {
		t.Fatal("expected SupportsVersion to report TLS 1.2")
	}

	if p.SupportsVersion(tls.VersionTLS13) {
		t.Fatal("expected SupportsVersion to report TLS 1.3 as unsupported")
	}

	if !p.SupportsCipherSuite(tls.TLS_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatal("expected SupportsCipherSuite to report configured suite")
	}

	if p.SupportsCipherSuite(tls.TLS_RSA_WITH_AES_256_CBC_SHA) {
		t.Fatal("expected SupportsCipherSuite to report missing suite as unsupported")
	}

	suites := p.CipherSuitesForVersion(tls.VersionTLS12)
	if len(suites) != 1 {
		t.Fatalf("expected one suite, got %d", len(suites))
	}

	suites[0] = tls.TLS_RSA_WITH_AES_256_CBC_SHA
	if p.SupportedCipherSuites[tls.VersionTLS12][0] != tls.TLS_RSA_WITH_AES_128_CBC_SHA {
		t.Fatal("expected CipherSuitesForVersion to return a copy")
	}
}

func stubSimulatorError(t *testing.T) {
	t.Helper()

	old := performSimulatorHandshakeFunc
	oldSSLv2 := performSimulatorSSLv2HandshakeFunc
	performSimulatorHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*tlssim.TLSHandshakeResult, error) {
		return nil, errors.New("simulator disabled for this test")
	}
	performSimulatorSSLv2HandshakeFunc = func([]uint32, string) (*tlssim.SSLv2HandshakeResult, error) {
		return nil, errors.New("simulator disabled for this test")
	}

	t.Cleanup(func() { performSimulatorHandshakeFunc = old })
	t.Cleanup(func() { performSimulatorSSLv2HandshakeFunc = oldSSLv2 })
}
