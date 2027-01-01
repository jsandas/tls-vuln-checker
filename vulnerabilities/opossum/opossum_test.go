package opossum

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls/dhetest"
	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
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
		if check.Vulnerable != result.NotVulnerable || check.Protocol != ProtocolImplicitTLS || check.Signal != SignalImplicitTLSOnly {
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
		if check.Vulnerable != result.NotVulnerable || check.Signal != SignalNone {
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
		if check.Vulnerable != result.NotVulnerable || check.Signal != SignalNone {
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
		if check.Vulnerable != result.Vulnerable || check.Signal != SignalHTTPTLSUpgrade {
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
		if check.Vulnerable != result.NotVulnerable || check.Protocol != ProtocolSMTP {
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
		if check.Vulnerable != result.Vulnerable || check.Protocol != ProtocolSMTP || check.Signal != SignalSTARTTLSCommandInjection {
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

func TestSTARTTLSDesyncProtocolsAndErrors(t *testing.T) {
	t.Parallel()

	var zero Opossum
	if zero.dialFunc() == nil {
		t.Fatal("expected default dialFunc to be non-nil")
	}

	cert := testutil.GenerateSelfSignedCert(t)
	protocols := []struct {
		name     string
		port     string
		protocol string
		greeting string
		accept   string
		reject   string
		injected string
		benign   string
	}{
		{"imap", "143", ProtocolIMAP, "* OK IMAP ready\r\n", "a001 OK Begin TLS\r\n", "a001 NO disabled\r\n", "a002 OK NOOP\r\n", "a002 BAD\r\n"},
		{"pop3", "110", ProtocolPOP3, "+OK POP3 ready\r\n", "+OK Begin TLS\r\n", "-ERR disabled\r\n", "+OK\r\n", "-ERR\r\n"},
		{"ftp", "21", ProtocolFTP, "220-Banner\r\n220 FTP ready\r\n", "234 Proceed\r\n", "500 Nope\r\n", "200 NOOP ok\r\n", "500 bad\r\n"},
	}

	for _, tc := range protocols {
		t.Run(tc.name+"_injected", func(t *testing.T) {
			t.Parallel()

			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
				r := bufio.NewReader(serverConn)
				_, _ = serverConn.Write([]byte(tc.greeting))
				_, _ = r.ReadString('\n')
				_, _ = serverConn.Write([]byte(tc.accept))
				tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
				if err := tlsSrv.Handshake(); err == nil {
					_, _ = tlsSrv.Write([]byte(tc.injected))
				}
			}()

			check := Opossum{
				DialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
			}
			if err := check.Check("mail.example.com", tc.port); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if check.Vulnerable != result.Vulnerable || check.Protocol != tc.protocol || check.Signal != SignalSTARTTLSCommandInjection {
				t.Fatalf("unexpected result: %+v", check)
			}
		})

		t.Run(tc.name+"_rejected_and_benign_tls", func(t *testing.T) {
			t.Parallel()

			check := Opossum{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return &testutil.StubConn{Data: []byte(tc.greeting + tc.reject)}, nil
				},
			}
			if err := check.Check("mail.example.com", tc.port); err != nil || check.Vulnerable != result.NotVulnerable {
				t.Fatalf("expected not vulnerable on reject, got vuln=%s err=%v", check.Vulnerable, err)
			}

			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
				r := bufio.NewReader(serverConn)
				_, _ = serverConn.Write([]byte(tc.greeting))
				_, _ = r.ReadString('\n')
				_, _ = serverConn.Write([]byte(tc.accept))
				tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
				if err := tlsSrv.Handshake(); err == nil {
					_, _ = tlsSrv.Write([]byte(tc.benign))
				}
			}()

			check = Opossum{
				DialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
			}
			if err := check.Check("mail.example.com", tc.port); err != nil || check.Vulnerable != result.NotVulnerable {
				t.Fatalf("expected not vulnerable on benign reply, got vuln=%s err=%v", check.Vulnerable, err)
			}
		})
	}

	t.Run("starttls_error_paths", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial boom")
		dlErr := errors.New("deadline boom")
		wrErr := errors.New("write boom")
		rdErr := errors.New("read boom")

		for _, port := range []string{"143", "25"} {
			c := Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, dialErr }}
			if err := c.Check("example.com", port); !errors.Is(err, dialErr) {
				t.Fatalf("port %s expected dial error, got %v", port, err)
			}
			c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
			}}
			if err := c.Check("example.com", port); !errors.Is(err, dlErr) {
				t.Fatalf("port %s expected deadline error, got %v", port, err)
			}
			c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{ReadErr: io.EOF}, nil
			}}
			if err := c.Check("example.com", port); err == nil {
				t.Fatalf("port %s expected greeting EOF error", port)
			}
		}

		// SMTP without STARTTLS
		c := Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: []byte("220 ok\r\n250-example.com\r\n250 PIPELINING\r\n")}, nil
		}}
		if err := c.Check("example.com", "25"); err != nil || c.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable without STARTTLS, got vuln=%s err=%v", c.Vulnerable, err)
		}

		// SMTP EHLO write error
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: []byte("220 ok\r\n"), WriteErr: wrErr}, nil
		}}
		if err := c.Check("example.com", "25"); !errors.Is(err, wrErr) {
			t.Fatalf("expected EHLO write error, got %v", err)
		}

		// SMTP unexpected EHLO and EOF
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: []byte("220 ok\r\n500 bad\r\n")}, nil
		}}
		if err := c.Check("example.com", "25"); err == nil {
			t.Fatal("expected unexpected EHLO error")
		}
		if _, err := readSMTPEHLO(bufio.NewReader(strings.NewReader("250-no-newline"))); err == nil {
			t.Fatal("expected EHLO EOF error")
		}

		// Pipeline probe: write error, EOF close, non-closed read error, failed TLS handshake, EOF after TLS handshake.
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: []byte("* OK\r\n"), WriteErr: wrErr}, nil
		}}
		if err := c.Check("example.com", "143"); !errors.Is(err, wrErr) {
			t.Fatalf("expected pipeline write error, got %v", err)
		}
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: []byte("* OK\r\n")}, nil
		}}
		if err := c.Check("example.com", "143"); err != nil || c.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable on closed pipeline reply, got vuln=%s err=%v", c.Vulnerable, err)
		}
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: []byte("* OK\r\n")}, {Err: rdErr}}}, nil
		}}
		if err := c.Check("example.com", "143"); !errors.Is(err, rdErr) {
			t.Fatalf("expected pipeline read error, got %v", err)
		}
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: []byte("* OK\r\na001 OK Begin TLS\r\nnot-tls")}, nil
		}}
		if err := c.Check("example.com", "143"); err != nil || c.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable on failed TLS handshake, got vuln=%s err=%v", c.Vulnerable, err)
		}

		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
			r := bufio.NewReader(serverConn)
			_, _ = serverConn.Write([]byte("* OK\r\n"))
			_, _ = r.ReadString('\n')
			_, _ = serverConn.Write([]byte("a001 OK Begin TLS\r\n"))
			tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
			_ = tlsSrv.Handshake()
		}()
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) { return clientConn, nil }}
		if err := c.Check("example.com", "143"); err != nil || c.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable on EOF after TLS handshake, got vuln=%s err=%v", c.Vulnerable, err)
		}
	})
}

func TestHTTPUpgradeRetryAndImplicitTLSDetection(t *testing.T) {
	t.Parallel()

	cert := testutil.GenerateSelfSignedCert(t)

	t.Run("retry TLS/1.0 succeeds with real TLS upgrade", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		c := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &testutil.StubConn{Data: []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")}, nil
				}
				clientConn, serverConn := net.Pipe()
				go func() {
					defer serverConn.Close()
					_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
					r := bufio.NewReader(serverConn)
					for {
						line, err := r.ReadString('\n')
						if err != nil || line == "\r\n" {
							break
						}
					}
					_, _ = serverConn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.0\r\n\r\n"))
					tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
					_ = tlsSrv.Handshake()
				}()

				return clientConn, nil
			},
		}

		if err := c.Check("example.com", "80"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.Vulnerable != result.Vulnerable || c.Signal != SignalHTTPTLSUpgrade {
			t.Fatalf("unexpected result: %+v", c)
		}
	})

	t.Run("retry returns implicit TLS alert", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		c := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &testutil.StubConn{Data: []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")}, nil
				}

				return &testutil.StubConn{Data: []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a}}, nil
			},
		}

		if err := c.Check("example.com", "80"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.Vulnerable != result.NotVulnerable || c.Protocol != ProtocolImplicitTLS {
			t.Fatalf("unexpected result: %+v", c)
		}
	})

	t.Run("retry returns error", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("retry dial boom")
		var dials atomic.Int32
		c := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &testutil.StubConn{Data: []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")}, nil
				}

				return nil, dialErr
			},
		}
		if err := c.Check("example.com", "80"); !errors.Is(err, dialErr) {
			t.Fatalf("expected retry error, got %v", err)
		}
	})

	t.Run("peek EOF detects implicit TLS endpoint", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		c := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &testutil.StubConn{ReadErr: io.EOF}, nil
				}
				clientConn, serverConn := net.Pipe()
				go func() {
					defer serverConn.Close()
					_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
					tlsSrv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{cert}})
					_ = tlsSrv.Handshake()
				}()

				return clientConn, nil
			},
		}

		if err := c.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if c.Vulnerable != result.NotVulnerable || c.Protocol != ProtocolImplicitTLS {
			t.Fatalf("unexpected result: %+v", c)
		}
	})

	t.Run("readHTTPResponse EOF falls back to implicit TLS probe and errors", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		c := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &testutil.StubConn{Data: []byte("HTTP/1.1 200 OK\r\n")}, nil
				}

				return nil, errors.New("not tls")
			},
		}
		if err := c.Check("example.com", "80"); err == nil {
			t.Fatal("expected error when EOF is not implicit TLS")
		}

		dlErr := errors.New("deadline boom")
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
		}}
		if err := c.Check("example.com", "80"); !errors.Is(err, dlErr) {
			t.Fatalf("expected deadline error, got %v", err)
		}

		wrErr := errors.New("write boom")
		c = Opossum{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{WriteErr: wrErr}, nil
		}}
		if err := c.Check("example.com", "80"); !errors.Is(err, wrErr) {
			t.Fatalf("expected write error, got %v", err)
		}

		if _, _, err := readHTTPResponse(bufio.NewReader(strings.NewReader("BADLINE\r\n\r\n"))); err == nil {
			t.Fatal("expected invalid status line error")
		}
		if _, _, err := readHTTPResponse(bufio.NewReader(strings.NewReader("HTTP/1.1 abc OK\r\n\r\n"))); err == nil {
			t.Fatal("expected non-numeric status code error")
		}
		if _, _, err := readHTTPResponse(bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nbadheader\r\n\r\n"))); err == nil {
			t.Fatal("expected malformed header error")
		}
	})
}

func TestCheckConsistencyAndProfileBehavior(t *testing.T) {
	t.Parallel()

	// Seed metadata then verify empty host/port, canceled ctx, and nil profile reset it.
	op := Opossum{
		Vulnerable: result.Vulnerable,
		Protocol:   ProtocolSMTP,
		Signal:     SignalSTARTTLSCommandInjection,
	}
	if err := op.CheckContext(context.Background(), "", "80"); err == nil || op.Status() != result.Error || op.Protocol != "" || op.Signal != SignalNone {
		t.Fatalf("expected reset error for empty host, got err=%v state=%+v", err, op)
	}
	if err := op.CheckContext(context.Background(), "example.com", ""); err == nil || op.Status() != result.Error || op.Protocol != "" || op.Signal != SignalNone {
		t.Fatalf("expected reset error for empty port, got err=%v state=%+v", err, op)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := op.CheckContext(ctx, "example.com", "80"); !errors.Is(err, context.Canceled) || op.Status() != result.Error || op.Signal != SignalNone {
		t.Fatalf("expected context.Canceled, got err=%v state=%+v", err, op)
	}
	if err := op.CheckWithProfile(ctx, &tlsprofile.Profile{Host: "example.com", Port: "443"}); !errors.Is(err, context.Canceled) || op.Status() != result.Error || op.Signal != SignalNone {
		t.Fatalf("expected context.Canceled from CheckWithProfile, got err=%v state=%+v", err, op)
	}
	if err := op.CheckWithProfile(context.Background(), nil); err == nil || op.Status() != result.Error || op.Signal != SignalNone {
		t.Fatalf("expected error for nil profile, got err=%v state=%+v", err, op)
	}
	if err := op.CheckWithProfile(context.Background(), &tlsprofile.Profile{Port: "443"}); err == nil || op.Status() != result.Error || op.Signal != SignalNone {
		t.Fatalf("expected error for empty host profile, got err=%v state=%+v", err, op)
	}
	if err := op.CheckWithProfile(context.Background(), &tlsprofile.Profile{Host: "example.com"}); err == nil || op.Status() != result.Error || op.Signal != SignalNone {
		t.Fatalf("expected error for empty port profile, got err=%v state=%+v", err, op)
	}

	// ProfileBuilder delegates to CheckWithProfile without recursion and respects Timeout.
	dialErr := errors.New("dial boom")
	dialCalled := false
	opBuilder := Opossum{
		Timeout: 250 * time.Millisecond,
		ProfileBuilder: func(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("expected deadline from Check")
			}

			return &tlsprofile.Profile{Host: host, Port: port}, nil
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true

			return nil, dialErr
		},
	}
	err := opBuilder.Check("example.com", "443")
	if !dialCalled || !errors.Is(err, dialErr) || opBuilder.Status() != result.Error {
		t.Fatalf("expected delegated dial error, got called=%v err=%v status=%s", dialCalled, err, opBuilder.Status())
	}
}

func TestDHEOnlyOpossumFallback(t *testing.T) {
	t.Parallel()

	t.Run("implicit TLS DHE-only endpoint", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &testutil.StubConn{ReadErr: io.EOF}, nil
				}
				cConn, sConn := net.Pipe()
				go func() {
					defer sConn.Close()
					_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
					_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
						Version:     tls.VersionTLS12,
						CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
					})
				}()

				return cConn, nil
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := check.CheckContext(ctx, "dh2048.badssl.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || check.Protocol != ProtocolImplicitTLS || check.Signal != SignalImplicitTLSOnly {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("HTTP 101 followed by DHE-only TLS handshake", func(t *testing.T) {
		t.Parallel()

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				cConn, sConn := net.Pipe()
				go func() {
					defer sConn.Close()
					_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
					r := bufio.NewReader(sConn)
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if line == "\r\n" {
							break
						}
					}
					_, _ = sConn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.2\r\n\r\n"))
					_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
						Version:     tls.VersionTLS12,
						CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
					})
				}()

				return cConn, nil
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := check.CheckContext(ctx, "dh2048.badssl.com", "8080"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || check.Signal != SignalHTTPTLSUpgrade {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("SMTP STARTTLS command injection over DHE-only TLS", func(t *testing.T) {
		t.Parallel()

		check := Opossum{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				cConn, sConn := net.Pipe()
				go func() {
					defer sConn.Close()
					_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
					r := bufio.NewReader(sConn)
					_, _ = sConn.Write([]byte("220 mail.example.com ESMTP\r\n"))
					_, _ = r.ReadString('\n') // EHLO
					_, _ = sConn.Write([]byte("250-mail.example.com\r\n250 STARTTLS\r\n"))
					_, _ = r.ReadString('\n') // STARTTLS
					_, _ = r.ReadString('\n') // pipelined NOOP
					_, _ = sConn.Write([]byte("220 Ready to start TLS\r\n"))
					srvSess, err := dhetest.Handshake(sConn, dhetest.ServerConfig{
						Version:     tls.VersionTLS12,
						CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
					})
					if err != nil {
						return
					}
					rec, encErr := srvSess.Session.EncryptServerRecord(tlsutil.RecordTypeApplicationData, []byte("250 2.0.0 Ok\r\n"))
					if encErr == nil {
						_, _ = sConn.Write(rec)
					}
				}()

				return cConn, nil
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := check.CheckContext(ctx, "mail.example.com", "587"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || check.Protocol != ProtocolSMTP || check.Signal != SignalSTARTTLSCommandInjection {
			t.Fatalf("unexpected result: %+v", check)
		}
	})
}

type deadlineRecordingConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Time
}

func (c *deadlineRecordingConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()

	return c.Conn.SetDeadline(t)
}

func (c *deadlineRecordingConn) maxDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	var maxT time.Time
	for _, d := range c.deadlines {
		if d.After(maxT) {
			maxT = d
		}
	}

	return maxT
}

func TestDHEFallbackPreservesPerAttemptTimeout(t *testing.T) {
	t.Parallel()

	t.Run("verifyTLSUpgrade does not widen deadline to parent context", func(t *testing.T) {
		t.Parallel()

		cConn, sConn := net.Pipe()
		defer sConn.Close()

		go func() {
			buf := make([]byte, 512)
			_, _ = sConn.Read(buf)
			// Stall until client deadline fires.
			time.Sleep(3 * time.Second)
		}()

		start := time.Now()
		recorded := &deadlineRecordingConn{Conn: cConn}
		if err := recorded.SetDeadline(start.Add(100 * time.Millisecond)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		check := Opossum{}
		if err := check.verifyTLSUpgrade(ctx, "example.com", recorded, true); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		elapsed := time.Since(start)
		if check.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected NotVulnerable, got %s", check.Vulnerable)
		}
		if elapsed > time.Second {
			t.Fatalf("expected short socket deadline to fire promptly, took %v", elapsed)
		}
		if maxD := recorded.maxDeadline(); maxD.After(start.Add(perAttemptTimeout + 250*time.Millisecond)) {
			t.Fatalf("DHE fallback widened deadline to %v (start+%v)", maxD, maxD.Sub(start))
		}
	})

	t.Run("runSTARTTLSPipelineProbe does not widen deadline to parent context", func(t *testing.T) {
		t.Parallel()

		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		go func() {
			r := bufio.NewReader(sConn)
			_, _ = r.ReadString('\n') // STARTTLS
			_, _ = r.ReadString('\n') // NOOP
			_, _ = sConn.Write([]byte("220 Ready to start TLS\r\n"))
			buf := make([]byte, 512)
			_, _ = sConn.Read(buf)
			time.Sleep(3 * time.Second)
		}()

		start := time.Now()
		recorded := &deadlineRecordingConn{Conn: cConn}
		if err := recorded.SetDeadline(start.Add(100 * time.Millisecond)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		check := Opossum{}
		err := check.runSTARTTLSPipelineProbe(ctx, recorded, bufio.NewReader(recorded), "mail.example.com", starttlsSpec{
			protocol:      ProtocolSMTP,
			pipelinedCmds: "STARTTLS\r\nNOOP\r\n",
			acceptPrefix:  "220 ",
			injectPrefix:  "250",
		}, true)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected NotVulnerable, got %s", check.Vulnerable)
		}
		if elapsed > time.Second {
			t.Fatalf("expected short socket deadline to fire promptly, took %v", elapsed)
		}
		if maxD := recorded.maxDeadline(); maxD.After(start.Add(perAttemptTimeout + 250*time.Millisecond)) {
			t.Fatalf("DHE fallback widened deadline to %v (start+%v)", maxD, maxD.Sub(start))
		}
	})

	t.Run("isImplicitTLSEndpoint gives DHE retry a fresh deadline", func(t *testing.T) {
		t.Parallel()

		var (
			dials       atomic.Int32
			goDeadline  time.Time
			dheDeadline time.Time
		)
		check := Opossum{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				n := dials.Add(1)
				dl, _ := ctx.Deadline()
				if n == 1 {
					goDeadline = dl
					// Simulate Go TLS attempt taking noticeable time before returning an alert.
					time.Sleep(150 * time.Millisecond)

					return &testutil.StubConn{Data: []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}}, nil
				}
				dheDeadline = dl
				cConn, sConn := net.Pipe()
				go func() {
					defer sConn.Close()
					_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
					_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
						Version:     tls.VersionTLS12,
						CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
					})
				}()

				return cConn, nil
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if !check.isImplicitTLSEndpoint(ctx, "dh2048.badssl.com", "443") {
			t.Fatal("expected implicit TLS DHE endpoint to be detected")
		}
		if !dheDeadline.After(goDeadline.Add(100 * time.Millisecond)) {
			t.Fatalf("expected fresh DHE retry deadline after Go deadline: go=%v dhe=%v", goDeadline, dheDeadline)
		}
	})
}
