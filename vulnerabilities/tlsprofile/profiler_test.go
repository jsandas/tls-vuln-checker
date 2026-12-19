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
)

func TestBuildValidatesInputs(t *testing.T) {
	p := NewProfiler()

	_, err := p.Build(nil, "127.0.0.1", "443")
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
