package tlsprofile

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls"
	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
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

			if len(ciphers) > 0 && protocolVer == ftls.VersionTLS10 {
				if slices.Contains(ciphers, ftls.TLS_RSA_WITH_RC4_128_SHA) {
					return &rawHandshakeResult{Protocol: ftls.VersionTLS10, Cipher: ftls.TLS_RSA_WITH_RC4_128_SHA}, nil
				}
				if slices.Contains(ciphers, ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA) {
					return &rawHandshakeResult{Protocol: ftls.VersionTLS10, Cipher: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, DHPrimeBits: 768}, nil
				}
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

	if _, _, _, _, _, err := p.probeVersionRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionSSL20); err == nil || !strings.Contains(err.Error(), "nil sslv2 result") {
		t.Fatalf("expected nil sslv2 result error, got %v", err)
	}

	if _, _, _, _, _, err := p.probeVersionRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12); err == nil || !strings.Contains(err.Error(), "nil result") {
		t.Fatalf("expected nil result error, got %v", err)
	}

	got, _, responded, err := p.probeCipherGroupRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionSSL20, []uint16{ftls.TLS_RSA_WITH_RC4_128_SHA})
	if err != nil || len(got) != 0 || responded {
		t.Fatalf("expected (nil, false, nil) for SSLv2 cipher probe, got (%v, %v, %v)", got, responded, err)
	}

	if _, _, _, err := p.probeCipherGroupRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, []uint16{ftls.TLS_RSA_WITH_RC4_128_SHA}); err == nil || !strings.Contains(err.Error(), "nil result") {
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

func TestBuildTreatsPerProbeTimeoutAsNonFatal(t *testing.T) {
	t.Parallel()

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
				return nil, fmt.Errorf("connection failed: %w", context.DeadlineExceeded)
			}

			if len(ciphers) == 0 && protocolVer == ftls.VersionTLS12 {
				return &rawHandshakeResult{Protocol: ftls.VersionTLS12, Cipher: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, DHPrimeBits: 2048}, nil
			}

			if len(ciphers) > 0 && protocolVer == ftls.VersionTLS12 {
				if slices.Contains(ciphers, ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) {
					return &rawHandshakeResult{Protocol: ftls.VersionTLS12, Cipher: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, DHPrimeBits: 2048}, nil
				}

				return nil, fmt.Errorf("connection failed: %w", context.DeadlineExceeded)
			}

			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
	}

	profile, err := p.Build(context.Background(), "dh2048.badssl.com", "443")
	if err != nil {
		t.Fatalf("expected per-probe timeouts to be non-fatal, got: %v", err)
	}

	if !profile.SupportsCipherSuite(ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatalf("expected initial version probe cipher suite to be preserved, got: %v", profile.SupportedCipherSuites)
	}

	if !profile.SupportsCipherSuite(ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) {
		t.Fatalf("expected discovered cipher suite to be preserved, got: %v", profile.SupportedCipherSuites)
	}

	if profile.CompressionProbeErrors[ftls.VersionTLS12] == "" {
		t.Fatal("expected compression timeout error to be recorded")
	}
}

func TestBuildReturnsFatalErrorWhenParentContextExpires(t *testing.T) {
	t.Parallel()

	t.Run("during probeCiphers", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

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
				if len(ciphers) == 0 && len(compressions) == 0 && protocolVer == ftls.VersionTLS12 {
					return &rawHandshakeResult{Protocol: ftls.VersionTLS12}, nil
				}
				if len(ciphers) > 0 && len(compressions) == 0 {
					cancel()

					return nil, context.Canceled
				}

				return nil, &tlsAlertError{Level: 2, Description: 40}
			},
			performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
				return nil, &tlsAlertError{Level: 2, Description: 40}
			},
		}

		_, err := p.Build(ctx, "example.com", "443")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from probeCiphers, got: %v", err)
		}
	})

	t.Run("during probeCompressions", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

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
					cancel()

					return nil, context.Canceled
				}
				if len(ciphers) == 0 && protocolVer == ftls.VersionTLS12 {
					return &rawHandshakeResult{Protocol: ftls.VersionTLS12}, nil
				}

				return nil, &tlsAlertError{Level: 2, Description: 40}
			},
			performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
				return nil, &tlsAlertError{Level: 2, Description: 40}
			},
		}

		_, err := p.Build(ctx, "example.com", "443")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled from probeCompressions, got: %v", err)
		}
	})
}

func TestProbeCiphersGroupAndEliminateReducesConnections(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	supported := []uint16{
		ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
	}

	p := &Profiler{
		Timeout: defaultProbeTimeout,
		performRawTLSHandshake: func(
			_ context.Context,
			_ time.Duration,
			_, _ string,
			protocolVer uint16,
			ciphers []uint16,
			_ []uint8,
		) (*rawHandshakeResult, error) {
			calls.Add(1)
			if protocolVer == ftls.VersionTLS12 {
				for _, s := range supported {
					if slices.Contains(ciphers, s) {
						return &rawHandshakeResult{Protocol: ftls.VersionTLS12, Cipher: s, DHPrimeBits: 2048}, nil
					}
				}
			}

			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
	}

	profile := &Profile{
		Host:                  "dh2048.badssl.com",
		Port:                  "443",
		SupportedVersions:     []uint16{ftls.VersionTLS12},
		SupportedCipherSuites: make(map[uint16][]uint16),
		DHGroupBits:           make(map[uint16]int),
	}

	err := p.probeCiphers(context.Background(), time.Second, "dh2048.badssl.com", "443", nil, map[uint16]bool{ftls.VersionTLS12: true}, profile)
	if err != nil {
		t.Fatalf("unexpected probeCiphers error: %v", err)
	}

	for _, s := range supported {
		if !profile.SupportsCipherSuite(s) {
			t.Fatalf("expected suite 0x%04x to be discovered, got: %v", s, profile.SupportedCipherSuites[ftls.VersionTLS12])
		}
	}

	if got := profile.MinDHGroupBits(); got != 2048 {
		t.Fatalf("expected MinDHGroupBits=2048, got %d", got)
	}

	if got := int(calls.Load()); got > 12 {
		t.Fatalf("expected group-and-eliminate to use <= 12 probes, used %d", got)
	}

	// Unoffered suite returned by a misbehaving server must terminate without looping.
	var unofferedCalls atomic.Int32
	badProber := &Profiler{
		Timeout: defaultProbeTimeout,
		performRawTLSHandshake: func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
			unofferedCalls.Add(1)

			return &rawHandshakeResult{Protocol: ftls.VersionTLS12, Cipher: 0xffff}, nil
		},
	}
	got, _, responded, err := badProber.probeCipherGroupRaw(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, []uint16{ftls.TLS_RSA_WITH_AES_128_CBC_SHA})
	if err != nil || responded || len(got) != 0 || unofferedCalls.Load() != 1 {
		t.Fatalf("expected single probe termination ignoring unoffered suite, got suites=%v responded=%v calls=%d err=%v", got, responded, unofferedCalls.Load(), err)
	}
}

func TestBuildAlertOnlyRawProbesDoNotSuppressGoFallback(t *testing.T) {
	t.Parallel()

	cert := testutil.GenerateSelfSignedCert(t)
	allowed := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	}

	p := &Profiler{
		Timeout:  defaultProbeTimeout,
		StartTLS: testutil.NoopStartTLS,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			cConn, sConn := net.Pipe()
			go func() {
				defer sConn.Close()
				_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
				srv := tls.Server(sConn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS12,
					MaxVersion:   tls.VersionTLS12,
					CipherSuites: allowed,
				})
				_ = srv.Handshake()
			}()

			return cConn, nil
		},
		performRawTLSHandshake: func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
		performRawSSLv2Handshake: func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
			return nil, &tlsAlertError{Level: 2, Description: 40}
		},
	}

	profile, err := p.Build(context.Background(), "example.com", "443")
	if err != nil {
		t.Fatalf("unexpected build error: %v", err)
	}

	for _, suite := range allowed {
		if !profile.SupportsCipherSuite(suite) {
			t.Fatalf("expected Go fallback to discover suite 0x%04x despite raw alerts, got: %v", suite, profile.SupportedCipherSuites[tls.VersionTLS12])
		}
	}
}

func TestSimulatorCipherSuitesCoverDHEClient(t *testing.T) {
	t.Parallel()

	for _, version := range []uint16{ftls.VersionTLS10, ftls.VersionTLS11, ftls.VersionTLS12} {
		candidates := simulatorCipherSuitesForVersion(version)
		for _, suite := range dhetls.CipherSuitesForVersion(version) {
			if !slices.Contains(candidates, suite) {
				t.Fatalf("version 0x%04x: simulatorCipherSuitesForVersion missing dhetls suite 0x%04x", version, suite)
			}
		}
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
