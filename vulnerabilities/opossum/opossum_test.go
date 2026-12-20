package opossum

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type dummyAddr string

func (d dummyAddr) Network() string { return "pipe" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	readBuf        *bytes.Buffer
	readErr        error
	writeErr       error
	setDeadlineErr error
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}

	if c.readBuf == nil {
		return 0, io.EOF
	}

	return c.readBuf.Read(p)
}

func (c *stubConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}

	return len(p), nil
}

func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(time.Time) error      { return c.setDeadlineErr }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

func TestCheckVulnerableWhenUpgradeAccepted(t *testing.T) {
	host, port, cleanup := startTestServer(t, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.0\r\n\r\n")
	defer cleanup()

	var check Opossum

	err := check.Check(host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenUpgradeRejected(t *testing.T) {
	host, port, cleanup := startTestServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	defer cleanup()

	var check Opossum

	err := check.Check(host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesDialError(t *testing.T) {
	old := dialContextFunc
	dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial error")
	}
	t.Cleanup(func() { dialContextFunc = old })

	var check Opossum

	err := check.Check("example.com", "80")
	if err == nil {
		t.Fatal("expected dial error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckConnectionErrorPaths(t *testing.T) {
	cases := []struct {
		name string
		conn net.Conn
	}{
		{
			name: "set deadline error",
			conn: &stubConn{setDeadlineErr: errors.New("deadline failed")},
		},
		{
			name: "write error",
			conn: &stubConn{writeErr: errors.New("write failed")},
		},
		{
			name: "readHTTPResponse error",
			conn: &stubConn{readBuf: bytes.NewBufferString("INVALID\r\n\r\n")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := dialContextFunc
			dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
				return tc.conn, nil
			}
			t.Cleanup(func() { dialContextFunc = old })

			var check Opossum

			err := check.Check("example.com", "80")
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}

			if check.Vulnerable != testFailed {
				t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
			}
		})
	}
}

func TestReadHTTPResponseErrors(t *testing.T) {
	cases := []struct {
		name string
		conn net.Conn
		want string
	}{
		{
			name: "read EOF on status line",
			conn: &stubConn{readErr: io.EOF},
			want: "EOF",
		},
		{
			name: "invalid status line",
			conn: &stubConn{readBuf: bytes.NewBufferString("INVALID\r\n\r\n")},
			want: "invalid http status line",
		},
		{
			name: "non-numeric status code",
			conn: &stubConn{readBuf: bytes.NewBufferString("HTTP/1.1 abc OK\r\n\r\n")},
			want: "abc",
		},
		{
			name: "malformed MIME header",
			conn: &stubConn{readBuf: bytes.NewBufferString("HTTP/1.1 101 Switching Protocols\r\nMalformedHeader\r\n\r\n")},
			want: "malformed MIME header",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readHTTPResponse(tc.conn)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestAcceptsTLSUpgrade(t *testing.T) {
	for _, proto := range []string{"TLS/1.0", "TLS/1.1", "TLS/1.2", "TLS/1.3", "TLS"} {
		if !acceptsTLSUpgrade(101, map[string][]string{
			"Connection": {"Upgrade"},
			"Upgrade":    {proto},
		}) {
			t.Fatalf("expected TLS upgrade acceptance for %s", proto)
		}
	}

	if acceptsTLSUpgrade(200, map[string][]string{
		"Connection": {"Upgrade"},
		"Upgrade":    {"TLS/1.2"},
	}) {
		t.Fatal("expected non-101 response to be rejected")
	}

	if acceptsTLSUpgrade(101, map[string][]string{
		"Connection": {"close"},
		"Upgrade":    {"TLS/1.2"},
	}) {
		t.Fatal("expected missing Connection: Upgrade to be rejected")
	}

	if acceptsTLSUpgrade(101, map[string][]string{
		"Connection": {"Upgrade"},
		"Upgrade":    {"websocket"},
	}) {
		t.Fatal("expected non-TLS upgrade to be rejected")
	}
}

func startTestServer(t *testing.T, response string) (string, string, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start listener: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(response))
	}()

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("failed to parse listener address: %v", err)
	}

	cleanup := func() {
		_ = ln.Close()
		<-done
	}

	return host, port, cleanup
}
