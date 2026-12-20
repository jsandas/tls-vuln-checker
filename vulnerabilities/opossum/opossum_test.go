package opossum

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	data     []byte
	pos      int
	written  []byte
	writeErr error
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}

	n := copy(p, c.data[c.pos:])
	c.pos += n

	return n, nil
}

func (c *stubConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}

	c.written = append(c.written, p...)

	return len(p), nil
}

func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

func generateSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestFormatHostHeader(t *testing.T) {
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
	t.Run("dial error", func(t *testing.T) {
		old := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("example.com", "80"); err == nil {
			t.Fatal("expected dial error")
		}
		if check.Vulnerable != testFailed {
			t.Fatalf("expected %s, got %s", testFailed, check.Vulnerable)
		}
	})

	t.Run("implicit TLS alert returns no", func(t *testing.T) {
		old := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{data: []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a}}, nil
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != notVulnerable || check.Protocol != protocolImplicitTLS || check.Signal != signalImplicitTLSOnly {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("http 400 returns no", func(t *testing.T) {
		old := dialContextFunc
		resp := "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{data: []byte(resp)}, nil
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("example.com", "80"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != notVulnerable || check.Signal != signalNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("bogus 101 without TLS handshake returns no", func(t *testing.T) {
		old := dialContextFunc
		resp := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\nnot-tls"
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{data: []byte(resp)}, nil
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("example.com", "80"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != notVulnerable || check.Signal != signalNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("real 101 followed by TLS handshake returns yes", func(t *testing.T) {
		cert := generateSelfSignedCert(t)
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

		old := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return clientConn, nil
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("example.com", "8080"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != vulnerable || check.Signal != signalHTTPTLSUpgrade {
			t.Fatalf("unexpected result: %+v", check)
		}
	})
}

func TestSMTPSTARTTLSDesync(t *testing.T) {
	t.Run("rejects pipelined STARTTLS returns no", func(t *testing.T) {
		transcript := "220 mail.example.com ESMTP\r\n" +
			"250-mail.example.com\r\n" +
			"250 STARTTLS\r\n" +
			"554 Command rejected\r\n"

		old := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{data: []byte(transcript)}, nil
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("mail.example.com", "25"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != notVulnerable || check.Protocol != protocolSMTP {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("executes pipelined NOOP inside TLS returns yes", func(t *testing.T) {
		cert := generateSelfSignedCert(t)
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

		old := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return clientConn, nil
		}
		t.Cleanup(func() { dialContextFunc = old })

		var check Opossum
		if err := check.Check("mail.example.com", "587"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != vulnerable || check.Protocol != protocolSMTP || check.Signal != signalSTARTTLSCommandInjection {
			t.Fatalf("unexpected result: %+v", check)
		}
	})
}

func TestAcceptsTLSUpgradeHelper(t *testing.T) {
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
	req := buildUpgradeRequest("::1", "8443", "TLS/1.2")
	if !strings.Contains(req, "Host: [::1]:8443\r\n") {
		t.Fatalf("missing IPv6 Host header in %q", req)
	}
}
