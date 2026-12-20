package opossum

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"

	"github.com/jsandas/tls-vuln-checker/internal/result"
	"github.com/jsandas/tls-vuln-checker/internal/testutil"
)

func TestFormatHostHeader(t *testing.T) {
	t.Parallel()

	cases := []struct {
		host, port, want string
	}{
		{"example.com", "80", "example.com"},
		{"example.com", "8080", "example.com:8080"},
		{"::1", "80", "[::1]"},
		{"::1", "443", "[::1]:443"},
	}

	for _, tc := range cases {
		if got := formatHostHeader(tc.host, tc.port); got != tc.want {
			t.Fatalf("formatHostHeader(%q, %q) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}
}

func TestHTTPUpgradeScenarios(t *testing.T) {
	t.Parallel()

	t.Run("dial error", func(t *testing.T) {
		t.Parallel()

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, errors.New("dial failed")
			},
		}
		if err := check.Check("example.com", "80"); err == nil {
			t.Fatal("expected dial error")
		}
		if check.Vulnerable != result.Error {
			t.Fatalf("expected %s, got %s", result.Error, check.Vulnerable)
		}
	})

	t.Run("implicit TLS alert returns no", func(t *testing.T) {
		t.Parallel()

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a}}, nil
			},
		}
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || check.Protocol != protocolImplicitTLS || check.Signal != signalImplicitTLSOnly {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("http 400 returns no", func(t *testing.T) {
		t.Parallel()

		resp := "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: []byte(resp)}, nil
			},
		}
		if err := check.Check("example.com", "80"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || check.Signal != signalNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("bogus 101 without TLS handshake returns no", func(t *testing.T) {
		t.Parallel()

		resp := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\nnot-tls"
		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: []byte(resp)}, nil
			},
		}
		if err := check.Check("example.com", "80"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || check.Signal != signalNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("real 101 followed by TLS handshake returns yes", func(t *testing.T) {
		t.Parallel()

		cert := testutil.GenerateSelfSignedCert(t)
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			r := bufio.NewReader(serverConn)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if line == "\r\n" {
					break
				}
			}
			_, _ = serverConn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\n"))
			tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			_ = tlsSrv.Handshake()
		}()

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			},
		}
		if err := check.Check("example.com", "8080"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || check.Signal != signalHTTPTLSUpgrade {
			t.Fatalf("unexpected result: %+v", check)
		}
	})
}

func TestSMTPSTARTTLSDesync(t *testing.T) {
	t.Parallel()

	t.Run("rejects pipelined STARTTLS returns no", func(t *testing.T) {
		t.Parallel()

		transcript := "220 mail.example.com ESMTP\r\n" +
			"250-mail.example.com\r\n" +
			"250 STARTTLS\r\n" +
			"554 Command rejected\r\n"

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: []byte(transcript)}, nil
			},
		}
		if err := check.Check("mail.example.com", "25"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || check.Protocol != protocolSMTP {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("executes pipelined NOOP inside TLS returns yes", func(t *testing.T) {
		t.Parallel()

		cert := testutil.GenerateSelfSignedCert(t)
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			r := bufio.NewReader(serverConn)
			_, _ = serverConn.Write([]byte("220 mail.example.com ESMTP\r\n"))
			_, _ = r.ReadString('\n') // EHLO
			_, _ = serverConn.Write([]byte("250-mail.example.com\r\n250 STARTTLS\r\n"))
			_, _ = r.ReadString('\n') // STARTTLS
			_, _ = r.ReadString('\n') // pipelined NOOP
			_, _ = serverConn.Write([]byte("220 Ready to start TLS\r\n"))
			tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := tlsSrv.Handshake(); err == nil {
				_, _ = tlsSrv.Write([]byte("250 2.0.0 Ok\r\n"))
			}
		}()

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			},
		}
		if err := check.Check("mail.example.com", "587"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || check.Protocol != protocolSMTP || check.Signal != signalSTARTTLSCommandInjection {
			t.Fatalf("unexpected result: %+v", check)
		}
	})
}

func TestAcceptsTLSUpgradeHelper(t *testing.T) {
	t.Parallel()

	headers := textproto.MIMEHeader{}
	headers.Set("Connection", "Upgrade")
	headers.Set("Upgrade", "TLS/1.2")

	if !acceptsTLSUpgrade(101, headers) {
		t.Fatal("expected 101 TLS upgrade to be accepted")
	}

	if acceptsTLSUpgrade(200, headers) {
		t.Fatal("expected 200 not to be accepted")
	}

	headers.Set("Upgrade", "h2c")
	if acceptsTLSUpgrade(101, headers) {
		t.Fatal("expected non-TLS upgrade not to be accepted")
	}
}

func TestBuildUpgradeRequestIncludesHostAndTokens(t *testing.T) {
	t.Parallel()

	req := buildUpgradeRequest("::1", "8443", "TLS/1.2")
	if !strings.Contains(req, "Host: [::1]:8443\r\n") {
		t.Fatalf("missing IPv6 Host header in %q", req)
	}
}
