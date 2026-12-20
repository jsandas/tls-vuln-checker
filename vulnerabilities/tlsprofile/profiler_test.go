package tlsprofile

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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

		if len(ciphers) == 1 && protocolVer == ftls.VersionTLS10 && ciphers[0] == ftls.TLS_RSA_WITH_RC4_128_SHA {
			return &tlssim.TLSHandshakeResult{
				Protocol: int(ftls.VersionTLS10),
				Cipher:   ftls.TLS_RSA_WITH_RC4_128_SHA,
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

	if !profile.SupportsVersion(ftls.VersionTLS10) {
		t.Fatalf("expected TLS 1.0 support from simulator probe, got: %v", profile.SupportedVersions)
	}

	if !profile.SupportsCipherSuite(ftls.TLS_RSA_WITH_RC4_128_SHA) {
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
		return &tlssim.SSLv2HandshakeResult{Protocol: int(ftls.VersionSSL20)}, nil
	}
	t.Cleanup(func() { performSimulatorHandshakeFunc = oldSimulator })
	t.Cleanup(func() { performSimulatorSSLv2HandshakeFunc = oldSSLv2Simulator })

	p := NewProfiler()
	profile, err := p.Build(context.Background(), "127.0.0.1", "443")
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	if !profile.SupportsVersion(ftls.VersionSSL20) {
		t.Fatalf("expected SSLv2 support from simulator probe, got: %v", profile.SupportedVersions)
	}
}

func TestProfileHelpers(t *testing.T) {
	p := &Profile{
		SupportedVersions: []uint16{ftls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
		},
	}

	if !p.SupportsVersion(ftls.VersionTLS12) {
		t.Fatal("expected SupportsVersion to report TLS 1.2")
	}

	if p.SupportsVersion(ftls.VersionTLS13) {
		t.Fatal("expected SupportsVersion to report TLS 1.3 as unsupported")
	}

	if !p.SupportsCipherSuite(ftls.TLS_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatal("expected SupportsCipherSuite to report configured suite")
	}

	if p.SupportsCipherSuite(ftls.TLS_RSA_WITH_AES_256_CBC_SHA) {
		t.Fatal("expected SupportsCipherSuite to report missing suite as unsupported")
	}

	suites := p.CipherSuitesForVersion(ftls.VersionTLS12)
	if len(suites) != 1 {
		t.Fatalf("expected one suite, got %d", len(suites))
	}

	suites[0] = ftls.TLS_RSA_WITH_AES_256_CBC_SHA
	if p.SupportedCipherSuites[ftls.VersionTLS12][0] != ftls.TLS_RSA_WITH_AES_128_CBC_SHA {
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

func TestNilProfileHelpers(t *testing.T) {
	var p *Profile

	if p.SupportsVersion(ftls.VersionTLS12) {
		t.Fatal("expected nil profile SupportsVersion to return false")
	}

	if p.SupportsCipherSuite(ftls.TLS_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatal("expected nil profile SupportsCipherSuite to return false")
	}

	if got := p.CipherSuitesForVersion(ftls.VersionTLS12); got != nil {
		t.Fatalf("expected nil suites for nil profile, got %v", got)
	}
}

func TestBuildDefaultTimeoutAndCompressionSorting(t *testing.T) {
	stubNoopStartTLS(t)

	shRec := buildServerHelloRecord(t, 0x01)
	oldDial := dialContextFunc
	dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
		return &stubConn{chunks: []readChunk{{data: shRec, err: io.EOF}}}, nil
	}
	t.Cleanup(func() { dialContextFunc = oldDial })

	oldSim := performSimulatorHandshakeFunc
	oldSSLv2 := performSimulatorSSLv2HandshakeFunc
	performSimulatorHandshakeFunc = func(
		protocolVer uint16,
		ciphers []uint16,
		_ []ftls.CurveID,
		_ string,
	) (*tlssim.TLSHandshakeResult, error) {
		if len(ciphers) == 0 && (protocolVer == tls.VersionTLS10 || protocolVer == tls.VersionTLS12 || protocolVer == tls.VersionTLS13) {
			return &tlssim.TLSHandshakeResult{Protocol: int(protocolVer)}, nil
		}

		return nil, errors.New("unsupported")
	}
	performSimulatorSSLv2HandshakeFunc = func([]uint32, string) (*tlssim.SSLv2HandshakeResult, error) {
		return nil, errors.New("unsupported sslv2")
	}
	t.Cleanup(func() {
		performSimulatorHandshakeFunc = oldSim
		performSimulatorSSLv2HandshakeFunc = oldSSLv2
	})

	p := &Profiler{Timeout: 0}
	profile, err := p.Build(context.Background(), "example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !profile.CompressionSupported {
		t.Fatal("expected CompressionSupported=true")
	}

	wantCompressed := []uint16{ftls.VersionTLS10, ftls.VersionTLS12}
	if !slices.Equal(profile.CompressionSupportedVersions, wantCompressed) {
		t.Fatalf("expected compressed versions %v, got %v", wantCompressed, profile.CompressionSupportedVersions)
	}

	if !slices.Equal(profile.CompressionProbedVersions, wantCompressed) {
		t.Fatalf("expected probed versions %v, got %v", wantCompressed, profile.CompressionProbedVersions)
	}

	if !profile.SupportsVersion(ftls.VersionTLS13) {
		t.Fatalf("expected TLS 1.3 support, got %v", profile.SupportedVersions)
	}
}

func TestSimulatorNilResultsAndHelpers(t *testing.T) {
	oldSim := performSimulatorHandshakeFunc
	oldSSLv2 := performSimulatorSSLv2HandshakeFunc
	performSimulatorHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*tlssim.TLSHandshakeResult, error) {
		return nil, nil
	}
	performSimulatorSSLv2HandshakeFunc = func([]uint32, string) (*tlssim.SSLv2HandshakeResult, error) {
		return nil, nil
	}
	t.Cleanup(func() {
		performSimulatorHandshakeFunc = oldSim
		performSimulatorSSLv2HandshakeFunc = oldSSLv2
	})

	if _, err := probeVersionWithSimulator("example.com", "443", ftls.VersionSSL20); err == nil || !strings.Contains(err.Error(), "nil sslv2 result") {
		t.Fatalf("expected nil sslv2 result error, got %v", err)
	}

	if _, err := probeVersionWithSimulator("example.com", "443", ftls.VersionTLS12); err == nil || !strings.Contains(err.Error(), "nil result") {
		t.Fatalf("expected nil result error, got %v", err)
	}

	got, err := probeCipherSuiteWithSimulator("example.com", "443", ftls.VersionSSL20, ftls.TLS_RSA_WITH_RC4_128_SHA)
	if err != nil || got {
		t.Fatalf("expected (false, nil) for SSLv2 cipher probe, got (%v, %v)", got, err)
	}

	if _, err := probeCipherSuiteWithSimulator("example.com", "443", ftls.VersionTLS12, ftls.TLS_RSA_WITH_RC4_128_SHA); err == nil || !strings.Contains(err.Error(), "nil result") {
		t.Fatalf("expected nil result error for cipher probe, got %v", err)
	}

	if got := serverNameFromHost("example.com"); got != "example.com" {
		t.Fatalf("expected example.com, got %q", got)
	}

	if got := serverNameFromHost("127.0.0.1"); got != "" {
		t.Fatalf("expected empty string for IP, got %q", got)
	}

	if got := simulatorCipherSuitesForVersion(ftls.VersionTLS13); got != nil {
		t.Fatalf("expected nil simulator suites for TLS 1.3, got %v", got)
	}

	errMap := make(map[uint16]string)
	mergeVersionError(errMap, ftls.VersionTLS12, "go-tls", nil)
	if len(errMap) != 0 {
		t.Fatalf("expected nil error not to be recorded, got %v", errMap)
	}

	mergeVersionError(errMap, ftls.VersionTLS12, "go-tls", errors.New("boom"))
	mergeVersionError(errMap, ftls.VersionTLS12, "go-tls", errors.New("boom"))
	mergeVersionError(errMap, ftls.VersionTLS12, "simulator", errors.New("other"))

	want := "go-tls: boom; simulator: other"
	if errMap[ftls.VersionTLS12] != want {
		t.Fatalf("expected %q, got %q", want, errMap[ftls.VersionTLS12])
	}
}
