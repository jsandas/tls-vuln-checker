package tlsprofile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

func TestBuildValidatesInputs(t *testing.T) {
	t.Parallel()

	p := NewProfiler()

	if _, err := p.Build(context.Background(), "", "443"); err == nil {
		t.Fatal("expected error for empty host")
	}

	if _, err := p.Build(context.Background(), "127.0.0.1", ""); err == nil {
		t.Fatal("expected error for empty port")
	}
}

func TestBuildDetectsTLS12Server(t *testing.T) {
	t.Parallel()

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

	p := newProfilerWithDisabledRawProbes()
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

	if profile.LeafCertificate == nil {
		t.Fatal("expected LeafCertificate to be captured")
	}

	if len(profile.PeerCertificates) == 0 {
		t.Fatal("expected PeerCertificates to be captured")
	}

	if profile.PublicKey() == nil {
		t.Fatal("expected PublicKey() to be non-nil")
	}
}

func TestBuildReturnsErrorWhenHostUnreachable(t *testing.T) {
	t.Parallel()

	p := &Profiler{
		Timeout: defaultProbeTimeout,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
		performRawTLSHandshake: func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
			return nil, errors.New("connection refused")
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, errors.New("connection refused")
		},
	}

	_, err := p.Build(context.Background(), "127.0.0.1", "443")
	if err == nil {
		t.Fatal("expected error when host is unreachable")
	}

	if !strings.Contains(err.Error(), "unable to reach TLS endpoint") {
		t.Fatalf("expected unreachable error, got: %v", err)
	}
}

func TestBuildHandlesProtocolAlertWithNoSupportedVersions(t *testing.T) {
	t.Parallel()

	p := &Profiler{
		Timeout: defaultProbeTimeout,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("go tls disabled")
		},
		performRawTLSHandshake: func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
			return nil, &tlsAlertError{Level: 2, Description: 70}
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, &tlsAlertError{Level: 2, Description: 70}
		},
	}

	profile, err := p.Build(context.Background(), "127.0.0.1", "443")
	if err != nil {
		t.Fatalf("expected nil error when server replied with TLS alerts, got: %v", err)
	}

	if len(profile.SupportedVersions) != 0 {
		t.Fatalf("expected no supported versions, got: %v", profile.SupportedVersions)
	}

	if len(profile.VersionProbeErrors) == 0 {
		t.Fatal("expected version probe errors to be recorded")
	}
}

func TestBuildMergesRawProbeDataAndDHBits(t *testing.T) {
	t.Parallel()

	p := &Profiler{
		Timeout: defaultProbeTimeout,
		StartTLS: func(_ context.Context, _ net.Conn, _ string) error {
			return errors.New("force go probe failure")
		},
		performRawTLSHandshake: func(
			_ context.Context,
			_ time.Duration,
			_, _ string,
			protocolVer uint16,
			ciphers []uint16,
			compressions []uint8,
		) (*rawHandshakeResult, error) {
			if len(compressions) > 0 && protocolVer == ftls.VersionTLS10 {
				return &rawHandshakeResult{Protocol: ftls.VersionTLS10, CompressionMethod: ftls.CompressionNone}, nil
			}

			if len(ciphers) == 0 && protocolVer == ftls.VersionTLS10 {
				return &rawHandshakeResult{Protocol: ftls.VersionTLS10, DHPrimeBits: 1024}, nil
			}

			if len(ciphers) == 1 && protocolVer == ftls.VersionTLS10 && ciphers[0] == ftls.TLS_RSA_WITH_RC4_128_SHA {
				return &rawHandshakeResult{Protocol: ftls.VersionTLS10, Cipher: ftls.TLS_RSA_WITH_RC4_128_SHA}, nil
			}

			if len(ciphers) == 1 && protocolVer == ftls.VersionTLS10 && ciphers[0] == ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA {
				return &rawHandshakeResult{Protocol: ftls.VersionTLS10, Cipher: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, DHPrimeBits: 768}, nil
			}

			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return &rawSSLv2Result{
				Protocol: ftls.VersionSSL20,
				Ciphers:  []uint32{ftls.SSL2_RC4_128_WITH_MD5},
			}, nil
		},
	}

	profile, err := p.Build(context.Background(), "127.0.0.1", "443")
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	if !profile.SupportsVersion(ftls.VersionTLS10) {
		t.Fatalf("expected TLS 1.0 support, got: %v", profile.SupportedVersions)
	}

	if !profile.SupportsVersion(ftls.VersionSSL20) {
		t.Fatalf("expected SSLv2 support, got: %v", profile.SupportedVersions)
	}

	if !profile.SupportsSSLv2CipherSuite(ftls.SSL2_RC4_128_WITH_MD5) {
		t.Fatalf("expected SSLv2 RC4 cipher suite, got: %v", profile.SSLv2CipherSuites)
	}

	if !profile.SupportsCipherSuite(ftls.TLS_RSA_WITH_RC4_128_SHA) {
		t.Fatalf("expected RC4 suite support, got: %v", profile.SupportedCipherSuites)
	}

	if got := profile.MinDHGroupBits(); got != 768 {
		t.Fatalf("expected MinDHGroupBits=768, got %d", got)
	}
}

func TestProfileHelpers(t *testing.T) {
	t.Parallel()

	p := &Profile{
		SupportedVersions: []uint16{ftls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
		},
		SSLv2CipherSuites: []uint32{ftls.SSL2_RC4_128_WITH_MD5},
		DHGroupBits: map[uint16]int{
			ftls.VersionTLS10: 1024,
			ftls.VersionTLS12: 2048,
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

	if !p.SupportsSSLv2CipherSuite(ftls.SSL2_RC4_128_WITH_MD5) {
		t.Fatal("expected SupportsSSLv2CipherSuite to report configured suite")
	}

	if p.MinDHGroupBits() != 1024 {
		t.Fatalf("expected MinDHGroupBits=1024, got %d", p.MinDHGroupBits())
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

func TestNilProfileHelpers(t *testing.T) {
	t.Parallel()

	var p *Profile

	if p.SupportsVersion(ftls.VersionTLS12) {
		t.Fatal("expected nil profile SupportsVersion to return false")
	}

	if p.SupportsCipherSuite(ftls.TLS_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatal("expected nil profile SupportsCipherSuite to return false")
	}

	if p.SupportsSSLv2CipherSuite(ftls.SSL2_RC4_128_WITH_MD5) {
		t.Fatal("expected nil profile SupportsSSLv2CipherSuite to return false")
	}

	if p.MinDHGroupBits() != 0 {
		t.Fatal("expected nil profile MinDHGroupBits to return 0")
	}

	if got := p.CipherSuitesForVersion(ftls.VersionTLS12); got != nil {
		t.Fatalf("expected nil suites for nil profile, got %v", got)
	}

	if got := p.PublicKey(); got != nil {
		t.Fatalf("expected nil public key for nil profile, got %v", got)
	}

	if got := (&Profile{}).PublicKey(); got != nil {
		t.Fatalf("expected nil public key for empty profile, got %v", got)
	}
}

func TestBuildCapturesSSLv3RawLeafCertificateDeterministically(t *testing.T) {
	t.Parallel()

	leafSSL3 := &x509.Certificate{Raw: []byte{0x01}}
	leafTLS12 := &x509.Certificate{Raw: []byte{0x02}}

	p := &Profiler{
		Timeout: defaultProbeTimeout,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("go tls disabled")
		},
		performRawTLSHandshake: func(
			_ context.Context,
			_ time.Duration,
			_, _ string,
			protocolVer uint16,
			ciphers []uint16,
			compressions []uint8,
		) (*rawHandshakeResult, error) {
			if len(compressions) > 0 {
				return &rawHandshakeResult{Protocol: protocolVer, CompressionMethod: ftls.CompressionNone}, nil
			}
			if len(ciphers) == 0 && protocolVer == ftls.VersionSSL30 {
				return &rawHandshakeResult{Protocol: ftls.VersionSSL30, LeafCertificate: leafSSL3}, nil
			}
			if len(ciphers) == 0 && protocolVer == ftls.VersionTLS12 {
				return &rawHandshakeResult{Protocol: ftls.VersionTLS12, LeafCertificate: leafTLS12}, nil
			}
			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
	}

	profile, err := p.Build(context.Background(), "example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if profile.LeafCertificate != leafTLS12 {
		t.Fatal("expected highest TLS version certificate (TLS 1.2) to be selected deterministically")
	}
}

func TestBuildDefaultTimeoutAndCompressionSorting(t *testing.T) {
	t.Parallel()

	p := &Profiler{
		Timeout: 0,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("go tls disabled")
		},
		performRawTLSHandshake: func(
			_ context.Context,
			_ time.Duration,
			_, _ string,
			protocolVer uint16,
			ciphers []uint16,
			compressions []uint8,
		) (*rawHandshakeResult, error) {
			if len(compressions) > 0 && (protocolVer == ftls.VersionTLS10 || protocolVer == ftls.VersionTLS12) {
				return &rawHandshakeResult{Protocol: protocolVer, CompressionMethod: ftls.CompressionDeflate}, nil
			}

			if len(ciphers) == 0 && (protocolVer == ftls.VersionTLS10 || protocolVer == ftls.VersionTLS12 || protocolVer == ftls.VersionTLS13) {
				return &rawHandshakeResult{Protocol: protocolVer}, nil
			}

			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
	}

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

func TestRawProberNilResultsAndSuiteCoverage(t *testing.T) {
	t.Parallel()

	p := &Profiler{
		performRawTLSHandshake: func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
			return nil, nil
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, nil
		},
	}

	if _, _, _, _, err := p.probeVersionRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionSSL20); err == nil || !strings.Contains(err.Error(), "nil sslv2 result") {
		t.Fatalf("expected nil sslv2 result error, got %v", err)
	}

	if _, _, _, _, err := p.probeVersionRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12); err == nil || !strings.Contains(err.Error(), "nil result") {
		t.Fatalf("expected nil result error, got %v", err)
	}

	got, _, err := p.probeCipherSuiteRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionSSL20, ftls.TLS_RSA_WITH_RC4_128_SHA)
	if err != nil || got {
		t.Fatalf("expected (false, nil) for SSLv2 cipher probe, got (%v, %v)", got, err)
	}

	if _, _, err := p.probeCipherSuiteRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, ftls.TLS_RSA_WITH_RC4_128_SHA); err == nil || !strings.Contains(err.Error(), "nil result") {
		t.Fatalf("expected nil result error for cipher probe, got %v", err)
	}

	tls12Suites := simulatorCipherSuitesForVersion(ftls.VersionTLS12)
	for _, want := range []uint16{
		ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5,
		ftls.TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA,
		ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA,
		ftls.TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA,
		ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
		ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
	} {
		if !slices.Contains(tls12Suites, want) {
			t.Fatalf("expected simulatorCipherSuitesForVersion to include 0x%04x", want)
		}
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
	mergeVersionError(errMap, ftls.VersionTLS12, "raw", errors.New("other"))

	want := "go-tls: boom; raw: other"
	if errMap[ftls.VersionTLS12] != want {
		t.Fatalf("expected %q, got %q", want, errMap[ftls.VersionTLS12])
	}
}

func newProfilerWithDisabledRawProbes() *Profiler {
	return &Profiler{
		Timeout: defaultProbeTimeout,
		performRawTLSHandshake: func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
			return nil, errors.New("raw disabled for this test")
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, errors.New("raw disabled for this test")
		},
	}
}
