package tlsprofile

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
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
	readBuf          bytes.Buffer
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}

	if c.idx >= len(c.chunks) {
		return 0, io.EOF
	}

	chunk := c.chunks[c.idx]
	c.idx++
	if len(chunk.data) > 0 {
		c.readBuf.Write(chunk.data)
		n, _ := c.readBuf.Read(p)
		if c.readBuf.Len() == 0 {
			return n, chunk.err
		}

		return n, nil
	}

	return 0, chunk.err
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

func buildServerHelloRecord(t *testing.T, suite uint16, compressionMethod uint8) []byte {
	t.Helper()

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       suite,
		CompressionMethod: compressionMethod,
	}

	msg, err := sh.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal ServerHello: %v", err)
	}

	rec, err := createTLSRecordForVersion(msg, ftls.VersionTLS12)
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

		rec := buildServerHelloRecord(t, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ftls.CompressionDeflate)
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

		rec := buildServerHelloRecord(t, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ftls.CompressionNone)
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

	t.Run("alert returns tlsAlertError", func(t *testing.T) {
		stubNoopStartTLS(t)

		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{chunks: []readChunk{{data: alert, err: io.EOF}}}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, err := probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err == nil || !isProtocolResponseError(err) {
			t.Fatalf("expected tlsAlertError, got %v", err)
		}
	})
}

func TestBuildCompressionClientHelloVersionAndOrder(t *testing.T) {
	if compressionProbeMethods[0] != ftls.CompressionDeflate {
		t.Fatalf("expected DEFLATE offered before Null, got %v", compressionProbeMethods)
	}

	if compressionProbeMethods[len(compressionProbeMethods)-1] != ftls.CompressionNone {
		t.Fatalf("expected Null offered last, got %v", compressionProbeMethods)
	}

	suites := compressionProbeCipherSuites(ftls.VersionTLS12)
	if !slices.Contains(suites, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) {
		t.Fatal("expected modern AEAD suite in TLS 1.2 compression probe")
	}

	ssl3Rec, err := buildCompressionClientHello(ftls.VersionSSL30, "example.com")
	if err != nil {
		t.Fatalf("unexpected SSLv3 ClientHello error: %v", err)
	}

	if binary.BigEndian.Uint16(ssl3Rec[1:3]) != ftls.VersionSSL30 {
		t.Fatalf("expected SSLv3 record version 0x0300, got 0x%04x", binary.BigEndian.Uint16(ssl3Rec[1:3]))
	}

	tls10Rec, err := buildCompressionClientHello(ftls.VersionTLS10, "example.com")
	if err != nil {
		t.Fatalf("unexpected TLS 1.0 ClientHello error: %v", err)
	}

	if binary.BigEndian.Uint16(tls10Rec[1:3]) != ftls.VersionTLS10 {
		t.Fatalf("expected TLS 1.0 record version 0x0301, got 0x%04x", binary.BigEndian.Uint16(tls10Rec[1:3]))
	}
}

func TestParseDHPrimeBits(t *testing.T) {
	p512 := make([]byte, 64)
	p512[0] = 0x80
	ske := make([]byte, 2+len(p512)+4)
	binary.BigEndian.PutUint16(ske[:2], uint16(len(p512)))
	copy(ske[2:], p512)

	if got := parseDHPrimeBits(ske); got != 512 {
		t.Fatalf("expected 512 bits, got %d", got)
	}

	if got := parseDHPrimeBits([]byte{0x00}); got != 0 {
		t.Fatalf("expected 0 for short input, got %d", got)
	}
}

func TestReadRawHandshakeResponseExtractsDHPrimeBits(t *testing.T) {
	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
		CompressionMethod: ftls.CompressionNone,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	p768 := make([]byte, 96)
	p768[0] = 0x80
	skeBody := make([]byte, 2+len(p768)+2)
	binary.BigEndian.PutUint16(skeBody[:2], uint16(len(p768)))
	copy(skeBody[2:], p768)
	skeMsg := make([]byte, 4+len(skeBody))
	skeMsg[0] = ftls.TypeServerKeyExchange
	skeMsg[3] = byte(len(skeBody))
	copy(skeMsg[4:], skeBody)

	doneMsg := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
	combined := append(append(shBytes, skeMsg...), doneMsg...)

	rec1, err := createTLSRecordForVersion(combined[:40], ftls.VersionTLS12)
	if err != nil {
		t.Fatalf("create record 1: %v", err)
	}

	rec2, err := createTLSRecordForVersion(combined[40:], ftls.VersionTLS12)
	if err != nil {
		t.Fatalf("create record 2: %v", err)
	}

	conn := &stubConn{chunks: []readChunk{{data: append(rec1, rec2...)}}}
	res, err := readRawHandshakeResponse(conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.DHPrimeBits != 768 {
		t.Fatalf("expected DHPrimeBits=768, got %d", res.DHPrimeBits)
	}
}

func TestCreateTLSRecordForVersionTooLarge(t *testing.T) {
	_, err := createTLSRecordForVersion(make([]byte, 65536), ftls.VersionTLS12)
	if err == nil || !strings.Contains(err.Error(), "handshake message too large") {
		t.Fatalf("expected too large error, got %v", err)
	}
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
