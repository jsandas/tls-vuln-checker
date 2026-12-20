package tlsprofile

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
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

type readChunk struct {
	data []byte
	err  error
}

type stubConn struct {
	chunks           []readChunk
	idx              int
	writeErr         error
	setWriteDeadline error
	setReadDeadline  error
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.idx >= len(c.chunks) {
		return 0, io.EOF
	}

	chunk := c.chunks[c.idx]
	c.idx++

	n := copy(p, chunk.data)

	return n, chunk.err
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

func buildServerHelloRecord(t *testing.T, compressionMethod uint8) []byte {
	t.Helper()

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
		CompressionMethod: compressionMethod,
	}

	msg, err := sh.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal ServerHello: %v", err)
	}

	rec, err := createTLSRecord(msg)
	if err != nil {
		t.Fatalf("failed to wrap ServerHello record: %v", err)
	}

	return rec
}

func TestProbeCompressionSupport(t *testing.T) {
	t.Run("skips SSLv2 and TLS 1.3", func(t *testing.T) {
		for _, ver := range []uint16{ftls.VersionSSL20, ftls.VersionTLS13} {
			got, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ver)
			if err != nil {
				t.Fatalf("unexpected error for version 0x%04x: %v", ver, err)
			}

			if got {
				t.Fatalf("expected false for version 0x%04x", ver)
			}
		}
	})

	t.Run("compression negotiated", func(t *testing.T) {
		stubNoopStartTLS(t)

		rec := buildServerHelloRecord(t, 0x01)
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{data: rec, err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got {
			t.Fatal("expected compression supported=true")
		}
	})

	t.Run("null compression negotiated", func(t *testing.T) {
		stubNoopStartTLS(t)

		rec := buildServerHelloRecord(t, ftls.CompressionNone)
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{data: rec, err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected compression supported=false")
		}
	})

	t.Run("sendClientHello error", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12); err == nil {
			t.Fatal("expected dial error")
		}
	})

	t.Run("extractServerHello alert error", func(t *testing.T) {
		stubNoopStartTLS(t)

		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{data: alert, err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12); err == nil {
			t.Fatal("expected alert error")
		}
	})

	t.Run("malformed ServerHello fails unmarshal", func(t *testing.T) {
		stubNoopStartTLS(t)

		badSH := []byte{0x16, 0x03, 0x03, 0x00, 0x06, 0x02, 0x00, 0x00, 0x02, 0x03, 0x03}
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{data: badSH, err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err == nil || !strings.Contains(err.Error(), "failed to unmarshal ServerHello") {
			t.Fatalf("expected unmarshal error, got %v", err)
		}
	})
}

func TestBuildCompressionClientHello(t *testing.T) {
	for _, host := range []string{"example.com", "127.0.0.1"} {
		rec, err := buildCompressionClientHello(ftls.VersionTLS12, host)
		if err != nil {
			t.Fatalf("unexpected error for %s: %v", host, err)
		}

		if len(rec) < 6 || rec[0] != 0x16 {
			t.Fatalf("unexpected record for %s: len=%d type=%x", host, len(rec), rec[0])
		}
	}
}

func TestCreateTLSRecordTooLarge(t *testing.T) {
	_, err := createTLSRecord(make([]byte, 65536))
	if err == nil || !strings.Contains(err.Error(), "handshake message too large") {
		t.Fatalf("expected too large error, got %v", err)
	}
}

func TestSendClientHello(t *testing.T) {
	t.Run("dial error", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial boom")
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1})
		if err == nil || !strings.Contains(err.Error(), "connection failed:") {
			t.Fatalf("expected wrapped connection error, got %v", err)
		}
	})

	t.Run("starttls error", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		oldStart := startTLSFunc
		startTLSFunc = func(context.Context, net.Conn, string) error {
			return errors.New("st boom")
		}
		t.Cleanup(func() { startTLSFunc = oldStart })

		_, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1})
		if err == nil || !strings.Contains(err.Error(), "starttls:") {
			t.Fatalf("expected wrapped starttls error, got %v", err)
		}
	})

	t.Run("set write deadline error", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{setWriteDeadline: errors.New("wd boom")}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1}); err == nil {
			t.Fatal("expected write deadline error")
		}
	})

	t.Run("write error", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{writeErr: errors.New("w boom")}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1}); err == nil {
			t.Fatal("expected write error")
		}
	})

	t.Run("set read deadline error", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{setReadDeadline: errors.New("rd boom")}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1}); err == nil {
			t.Fatal("expected read deadline error")
		}
	})

	t.Run("multi-chunk read then EOF", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{
				chunks: []readChunk{
					{data: []byte("abc")},
					{data: []byte("def"), err: io.EOF},
				},
			}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if string(got) != "abcdef" {
			t.Fatalf("expected abcdef, got %q", got)
		}
	})

	t.Run("read data then timeout", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{
				chunks: []readChunk{
					{data: []byte("partial"), err: timeoutErr{}},
				},
			}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		got, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if string(got) != "partial" {
			t.Fatalf("expected partial, got %q", got)
		}
	})

	t.Run("empty EOF returns error", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1})
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	})

	t.Run("partial data with non-timeout error", func(t *testing.T) {
		stubNoopStartTLS(t)

		readErr := errors.New("connection reset")
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{data: []byte("part"), err: readErr}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, err := sendClientHello(context.Background(), time.Second, "example.com", "443", []byte{1})
		if !errors.Is(err, readErr) {
			t.Fatalf("expected %v, got %v", readErr, err)
		}
	})
}

func TestExtractServerHello(t *testing.T) {
	t.Run("2-byte alert", func(t *testing.T) {
		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		_, err := extractServerHello(alert)
		if err == nil || !strings.Contains(err.Error(), "tls alert: level=2 description=40") {
			t.Fatalf("unexpected alert error: %v", err)
		}
	})

	t.Run("malformed alert", func(t *testing.T) {
		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x01, 0x02}
		_, err := extractServerHello(alert)
		if err == nil || !strings.Contains(err.Error(), "tls alert with malformed payload length 1") {
			t.Fatalf("unexpected malformed alert error: %v", err)
		}
	})

	t.Run("truncated TLS record", func(t *testing.T) {
		_, err := extractServerHello([]byte{0x16, 0x03, 0x03, 0x00, 0x10, 0x02})
		if err == nil || !strings.Contains(err.Error(), "no ServerHello found") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("skips preceding handshake message", func(t *testing.T) {
		helloRequest := []byte{0x00, 0x00, 0x00, 0x00}
		sh := &ftls.ServerHelloMsg{
			Vers:              tls.VersionTLS12,
			Random:            make([]byte, 32),
			CipherSuite:       tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			CompressionMethod: 0x01,
		}
		shMsg, err := sh.Marshal()
		if err != nil {
			t.Fatalf("failed to marshal ServerHello: %v", err)
		}

		combined := append(append([]byte(nil), helloRequest...), shMsg...)
		rec, err := createTLSRecord(combined)
		if err != nil {
			t.Fatalf("failed to wrap record: %v", err)
		}

		got, err := extractServerHello(rec)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !bytes.Equal(got, shMsg) {
			t.Fatalf("expected extracted ServerHello to match")
		}
	})

	t.Run("truncated handshake message inside record", func(t *testing.T) {
		rec := []byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x10, 0x00}
		_, err := extractServerHello(rec)
		if err == nil || !strings.Contains(err.Error(), "no ServerHello found") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("skips non-handshake record before ServerHello", func(t *testing.T) {
		ccs := []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}
		shRec := buildServerHelloRecord(t, 0x01)
		data := append(append([]byte(nil), ccs...), shRec...)

		got, err := extractServerHello(data)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if len(got) == 0 || got[0] != ftls.TypeServerHello {
			t.Fatalf("expected ServerHello message, got %x", got)
		}
	})
}

func TestIsTimeoutError(t *testing.T) {
	if !isTimeoutError(timeoutErr{}) {
		t.Fatal("expected timeoutErr to return true")
	}

	if isTimeoutError(nonTimeoutNetErr{}) {
		t.Fatal("expected nonTimeoutNetErr to return false")
	}

	if isTimeoutError(errors.New("plain error")) {
		t.Fatal("expected plain error to return false")
	}
}
