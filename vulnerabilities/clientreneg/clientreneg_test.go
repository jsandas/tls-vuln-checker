package clientreneg

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return false }

type nonTimeoutNetErr struct{}

func (nonTimeoutNetErr) Error() string   { return "non-timeout network error" }
func (nonTimeoutNetErr) Timeout() bool   { return false }
func (nonTimeoutNetErr) Temporary() bool { return false }

type dummyAddr string

func (d dummyAddr) Network() string { return "pipe" }
func (d dummyAddr) String() string  { return string(d) }

type readStep struct {
	data []byte
	err  error
}

type stubConn struct {
	reads            []readStep
	readIdx          int
	writeCalls       int
	failWriteOnCall  int
	writeErr         error
	setWriteDeadline error
	setReadDeadline  error
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.readIdx >= len(c.reads) {
		return 0, io.EOF
	}

	step := c.reads[c.readIdx]
	c.readIdx++

	n := copy(p, step.data)

	return n, step.err
}

func (c *stubConn) Write(p []byte) (int, error) {
	c.writeCalls++
	if c.failWriteOnCall > 0 && c.writeCalls == c.failWriteOnCall {
		return 0, c.writeErr
	}

	return len(p), nil
}

func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return c.setReadDeadline }
func (c *stubConn) SetWriteDeadline(time.Time) error { return c.setWriteDeadline }

func stubNoopStartTLS(t *testing.T) {
	t.Helper()

	old := startTLSFunc
	startTLSFunc = func(context.Context, net.Conn, string) error {
		return nil
	}
	t.Cleanup(func() { startTLSFunc = old })
}

func TestCheckVulnerable(t *testing.T) {
	old := probeFunc
	probeFunc = func(context.Context, string, string) (bool, error) {
		return true, nil
	}
	t.Cleanup(func() { probeFunc = old })

	var check ClientInitiatedRenegotiation

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerable(t *testing.T) {
	old := probeFunc
	probeFunc = func(context.Context, string, string) (bool, error) {
		return false, nil
	}
	t.Cleanup(func() { probeFunc = old })

	var check ClientInitiatedRenegotiation

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesError(t *testing.T) {
	old := probeFunc
	probeFunc = func(context.Context, string, string) (bool, error) {
		return false, errors.New("probe error")
	}
	t.Cleanup(func() { probeFunc = old })

	var check ClientInitiatedRenegotiation

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected probe error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestProbeRenegotiation(t *testing.T) {
	serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
	changeCipherSpec := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}

	t.Run("vulnerable when second ServerHello received", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{reads: []readStep{{data: serverHello}, {data: serverHello}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeRenegotiation(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got {
			t.Fatal("expected vulnerable=true")
		}
	})

	t.Run("not vulnerable when first response lacks ServerHello", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{reads: []readStep{{data: alert}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeRenegotiation(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected vulnerable=false")
		}
	})

	t.Run("not vulnerable when second write fails", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{
				reads:           []readStep{{data: serverHello}},
				failWriteOnCall: 2,
				writeErr:        errors.New("write failed"),
			}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeRenegotiation(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected vulnerable=false")
		}
	})

	t.Run("not vulnerable when second read fails", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{
				reads: []readStep{
					{data: serverHello},
					{err: timeoutErr{}},
				},
			}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeRenegotiation(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected vulnerable=false")
		}
	})

	t.Run("not vulnerable when second response contains alert", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{reads: []readStep{{data: serverHello}, {data: alert}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeRenegotiation(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected vulnerable=false")
		}
	})

	t.Run("not vulnerable when second response has neither alert nor ServerHello", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{reads: []readStep{{data: serverHello}, {data: changeCipherSpec}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeRenegotiation(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected vulnerable=false")
		}
	})

	t.Run("error when dial fails", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := probeRenegotiation(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected dial error")
		}
	})

	t.Run("error when starttls fails", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		oldStartTLS := startTLSFunc
		startTLSFunc = func(context.Context, net.Conn, string) error {
			return errors.New("starttls failed")
		}
		t.Cleanup(func() { startTLSFunc = oldStartTLS })

		if _, err := probeRenegotiation(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected starttls error")
		}
	})

	t.Run("error when SetWriteDeadline fails", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{setWriteDeadline: errors.New("deadline failed")}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := probeRenegotiation(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected set write deadline error")
		}
	})

	t.Run("error when first write fails", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{failWriteOnCall: 1, writeErr: errors.New("first write failed")}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := probeRenegotiation(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected first write error")
		}
	})

	t.Run("error when first read fails", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{reads: []readStep{{err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := probeRenegotiation(context.Background(), "example.com", "443"); err == nil {
			t.Fatal("expected first read error")
		}
	})
}

func TestBuildClientHello(t *testing.T) {
	for _, host := range []string{"example.com", "127.0.0.1"} {
		rec, err := buildClientHello(host)
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", host, err)
		}

		if len(rec) < 6 {
			t.Fatalf("expected record length >= 6, got %d", len(rec))
		}

		if rec[0] != 0x16 || rec[1] != 0x03 || rec[2] != 0x03 {
			t.Fatalf("unexpected record header: %x", rec[:3])
		}

		declared := int(binary.BigEndian.Uint16(rec[3:5]))
		if declared != len(rec)-5 {
			t.Fatalf("declared length %d != actual payload length %d", declared, len(rec)-5)
		}
	}
}

func TestReadResponse(t *testing.T) {
	t.Run("set read deadline error", func(t *testing.T) {
		conn := &stubConn{setReadDeadline: errors.New("deadline error")}
		if _, err := readResponse(conn); err == nil {
			t.Fatal("expected deadline error")
		}
	})

	t.Run("timeout error", func(t *testing.T) {
		conn := &stubConn{reads: []readStep{{err: timeoutErr{}}}}
		_, err := readResponse(conn)
		if err == nil || !strings.Contains(err.Error(), "timeout") {
			t.Fatalf("expected timeout error, got %v", err)
		}
	})

	t.Run("eof error", func(t *testing.T) {
		conn := &stubConn{reads: []readStep{{err: io.EOF}}}
		_, err := readResponse(conn)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	})

	t.Run("success", func(t *testing.T) {
		want := []byte{0x16, 0x03, 0x03, 0x00, 0x01, 0x02}
		conn := &stubConn{reads: []readStep{{data: want}}}
		got, err := readResponse(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if string(got) != string(want) {
			t.Fatalf("expected %x, got %x", want, got)
		}
	})
}

func TestContainsFunctions(t *testing.T) {
	serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
	ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
	truncated := []byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x02}

	if !containsServerHello(serverHello) {
		t.Fatal("expected serverhello detection")
	}

	if !containsServerHello(append(append([]byte(nil), ccs...), serverHello...)) {
		t.Fatal("expected serverhello detection in second record")
	}

	if containsServerHello(nil) {
		t.Fatal("expected false for empty input")
	}

	if containsServerHello(truncated) {
		t.Fatal("expected false for truncated record")
	}

	if containsServerHello(alert) {
		t.Fatal("expected false for alert record")
	}

	if !containsAlert(alert) {
		t.Fatal("expected alert detection")
	}

	if !containsAlert(append(append([]byte(nil), ccs...), alert...)) {
		t.Fatal("expected alert detection in second record")
	}

	if containsAlert(nil) {
		t.Fatal("expected false for empty input")
	}

	if containsAlert(truncated) {
		t.Fatal("expected false for truncated record")
	}

	if containsAlert(serverHello) {
		t.Fatal("expected false for serverhello record")
	}
}

func TestIsTimeout(t *testing.T) {
	if !isTimeout(timeoutErr{}) {
		t.Fatal("expected timeoutErr to return true")
	}

	if isTimeout(nonTimeoutNetErr{}) {
		t.Fatal("expected nonTimeoutNetErr to return false")
	}

	if isTimeout(errors.New("plain error")) {
		t.Fatal("expected plain error to return false")
	}
}

func TestServerNameFromHost(t *testing.T) {
	if got := serverNameFromHost("127.0.0.1"); got != "" {
		t.Fatalf("expected empty server name for IPv4, got %q", got)
	}

	if got := serverNameFromHost("::1"); got != "" {
		t.Fatalf("expected empty server name for IPv6, got %q", got)
	}

	if got := serverNameFromHost("example.com"); got != "example.com" {
		t.Fatalf("expected example.com, got %q", got)
	}
}
