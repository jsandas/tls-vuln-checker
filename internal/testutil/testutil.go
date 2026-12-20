package testutil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

// DummyAddr is a minimal net.Addr for stub connections in unit tests.
type DummyAddr string

func (d DummyAddr) Network() string { return "tcp" }
func (d DummyAddr) String() string  { return string(d) }

// TimeoutErr implements net.Error with Timeout() == true.
type TimeoutErr struct{}

func (TimeoutErr) Error() string   { return "i/o timeout" }
func (TimeoutErr) Timeout() bool   { return true }
func (TimeoutErr) Temporary() bool { return false }

// NonTimeoutNetErr implements net.Error with Timeout() == false.
type NonTimeoutNetErr struct{}

func (NonTimeoutNetErr) Error() string   { return "non-timeout network error" }
func (NonTimeoutNetErr) Timeout() bool   { return false }
func (NonTimeoutNetErr) Temporary() bool { return false }

// ReadChunk defines one scripted Read response for StubConn.
type ReadChunk struct {
	Data []byte
	Err  error
}

// StubConn is a configurable in-memory net.Conn mock for unit tests.
type StubConn struct {
	Data   []byte
	Reader io.Reader
	Chunks []ReadChunk

	ReadErr             error
	WriteErr            error
	CloseErr            error
	SetDeadlineErr      error
	SetReadDeadlineErr  error
	SetWriteDeadlineErr error

	Written           []byte
	LastDeadline      time.Time
	LastReadDeadline  time.Time
	LastWriteDeadline time.Time

	pos      int
	chunkIdx int
	chunkBuf bytes.Buffer
}

func (c *StubConn) Read(p []byte) (int, error) {
	if c.Reader != nil {
		return c.Reader.Read(p)
	}

	if len(c.Chunks) > 0 || c.chunkBuf.Len() > 0 {
		if c.chunkBuf.Len() > 0 {
			return c.chunkBuf.Read(p)
		}

		if c.chunkIdx >= len(c.Chunks) {
			return 0, io.EOF
		}

		chunk := c.Chunks[c.chunkIdx]
		c.chunkIdx++
		if len(chunk.Data) > 0 {
			c.chunkBuf.Write(chunk.Data)
			n, _ := c.chunkBuf.Read(p)
			if c.chunkBuf.Len() == 0 {
				return n, chunk.Err
			}

			return n, nil
		}

		return 0, chunk.Err
	}

	if c.ReadErr != nil {
		return 0, c.ReadErr
	}

	if c.pos >= len(c.Data) {
		return 0, io.EOF
	}

	n := copy(p, c.Data[c.pos:])
	c.pos += n

	return n, nil
}

func (c *StubConn) Write(p []byte) (int, error) {
	if c.WriteErr != nil {
		return 0, c.WriteErr
	}

	c.Written = append(c.Written, p...)

	return len(p), nil
}

func (c *StubConn) Close() error         { return c.CloseErr }
func (c *StubConn) LocalAddr() net.Addr  { return DummyAddr("local") }
func (c *StubConn) RemoteAddr() net.Addr { return DummyAddr("remote") }

func (c *StubConn) SetDeadline(t time.Time) error {
	c.LastDeadline = t

	return c.SetDeadlineErr
}

func (c *StubConn) SetReadDeadline(t time.Time) error {
	c.LastReadDeadline = t

	return c.SetReadDeadlineErr
}

func (c *StubConn) SetWriteDeadline(t time.Time) error {
	c.LastWriteDeadline = t

	return c.SetWriteDeadlineErr
}

// NoopStartTLS is a no-op StartTLS hook for unit tests.
func NoopStartTLS(context.Context, net.Conn, string) error { return nil }

// BuildTLSRecord wraps payload in a 5-byte TLS record header for tests.
func BuildTLSRecord(t *testing.T, recType uint8, version uint16, payload []byte) []byte {
	t.Helper()

	if len(payload) > 0xffff {
		t.Fatalf("record payload too large: %d", len(payload))
	}

	rec := make([]byte, 5+len(payload))
	rec[0] = recType
	binary.BigEndian.PutUint16(rec[1:3], version)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload))) // #nosec G115 -- checked above.
	copy(rec[5:], payload)

	return rec
}

// GenerateSelfSignedCert creates an ephemeral ECDSA P-256 certificate for TLS tests.
func GenerateSelfSignedCert(t *testing.T) tls.Certificate {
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
