package clientreneg

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	data []byte
	pos  int
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}

	n := copy(p, c.data[c.pos:])
	c.pos += n

	return n, nil
}

func (c *stubConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

func TestCheckModes(t *testing.T) {
	old := probeFunc
	t.Cleanup(func() { probeFunc = old })

	t.Run("secure client initiated", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (probeOutcome, error) {
			return probeOutcome{
				accepted:          true,
				secureReneg:       true,
				renegotiationMode: modeSecureClientInitiated,
			}, nil
		}

		var check ClientInitiatedRenegotiation
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != vulnerable || !check.SecureRenegotiation || check.RenegotiationMode != modeSecureClientInitiated {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("insecure client initiated", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (probeOutcome, error) {
			return probeOutcome{
				accepted:          true,
				secureReneg:       false,
				renegotiationMode: modeInsecureClientInitiated,
			}, nil
		}

		var check ClientInitiatedRenegotiation
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != vulnerable || check.SecureRenegotiation || check.RenegotiationMode != modeInsecureClientInitiated {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (probeOutcome, error) {
			return probeOutcome{accepted: false, secureReneg: true, renegotiationMode: modeNone}, nil
		}

		var check ClientInitiatedRenegotiation
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != notVulnerable || !check.SecureRenegotiation || check.RenegotiationMode != modeNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("error", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (probeOutcome, error) {
			return probeOutcome{}, errors.New("dial failed")
		}

		var check ClientInitiatedRenegotiation
		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected error")
		}
		if check.Vulnerable != testFailed || check.RenegotiationMode != modeNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})
}

func makeSymmetricSessions(t *testing.T, version, suite uint16) (*recordSession, *recordSession) {
	t.Helper()

	master := bytes.Repeat([]byte{0x11}, 48)
	cRand := bytes.Repeat([]byte{0x22}, 32)
	sRand := bytes.Repeat([]byte{0x33}, 32)

	client, err := newRecordSession(version, suite, master, cRand, sRand)
	if err != nil {
		t.Fatalf("client session: %v", err)
	}

	server, err := newRecordSession(version, suite, master, cRand, sRand)
	if err != nil {
		t.Fatalf("server session: %v", err)
	}

	// Swap server write keys into client read keys on the mock server side.
	server.clientKey, server.serverKey = server.serverKey, server.clientKey
	server.clientIV, server.serverIV = server.serverIV, server.clientIV
	server.clientMACKey, server.serverMACKey = server.serverMACKey, server.clientMACKey

	return client, server
}

func TestRecordSessionRoundTripAllModes(t *testing.T) {
	suites := []struct {
		version uint16
		suite   uint16
	}{
		{tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		{tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		{tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		{tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256},
		{tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		{tls.VersionTLS10, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
	}

	for _, tc := range suites {
		client, server := makeSymmetricSessions(t, tc.version, tc.suite)
		msg := []byte{ftls.TypeFinished, 0x00, 0x00, 0x0c, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

		rec, err := client.encryptRecord(tlsRecordTypeHandshake, msg)
		if err != nil {
			t.Fatalf("encrypt (0x%04x/0x%04x): %v", tc.version, tc.suite, err)
		}

		// Verify the server-side decryption helper recovers the client Finished record.
		plainServer, err := newRecordSession(tc.version, tc.suite, bytes.Repeat([]byte{0x11}, 48), bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32))
		if err != nil {
			t.Fatalf("plain server session (0x%04x/0x%04x): %v", tc.version, tc.suite, err)
		}
		pt, err := plainServer.decryptClientRecordAtSeq(0, tlsRecordTypeHandshake, rec[5:])
		if err != nil {
			t.Fatalf("decrypt client finished (0x%04x/0x%04x): %v", tc.version, tc.suite, err)
		}
		if !bytes.Equal(pt, msg) {
			t.Fatalf("plaintext mismatch (0x%04x/0x%04x): got %x want %x", tc.version, tc.suite, pt, msg)
		}
		_ = server
	}
}

func TestReadRenegotiationReply(t *testing.T) {
	t.Run("accepts encrypted ServerHello split across records", func(t *testing.T) {
		client, server := makeSymmetricSessions(t, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)

		sh := &ftls.ServerHelloMsg{
			Vers:              ftls.VersionTLS12,
			Random:            make([]byte, 32),
			CipherSuite:       ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			CompressionMethod: ftls.CompressionNone,
		}
		shBytes, err := sh.Marshal()
		if err != nil {
			t.Fatalf("marshal ServerHello: %v", err)
		}

		rec1, err := server.encryptRecord(tlsRecordTypeHandshake, shBytes[:12])
		if err != nil {
			t.Fatalf("encrypt rec1: %v", err)
		}
		rec2, err := server.encryptRecord(tlsRecordTypeHandshake, shBytes[12:])
		if err != nil {
			t.Fatalf("encrypt rec2: %v", err)
		}

		accepted, err := readRenegotiationReply(&stubConn{data: append(rec1, rec2...)}, client)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !accepted {
			t.Fatal("expected renegotiation accepted=true")
		}
	})

	t.Run("rejects encrypted no_renegotiation alert", func(t *testing.T) {
		client, server := makeSymmetricSessions(t, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
		alert, err := server.encryptRecord(tlsRecordTypeAlert, []byte{1, 100})
		if err != nil {
			t.Fatalf("encrypt alert: %v", err)
		}

		accepted, err := readRenegotiationReply(&stubConn{data: alert}, client)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if accepted {
			t.Fatal("expected renegotiation accepted=false on alert")
		}
	})
}

func TestRenegTapConnCapturesExtensionAndFinished(t *testing.T) {
	sh := &ftls.ServerHelloMsg{
		Vers:                         ftls.VersionTLS12,
		Random:                       bytes.Repeat([]byte{0xaa}, 32),
		CipherSuite:                  ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		CompressionMethod:            ftls.CompressionNone,
		SecureRenegotiationSupported: true,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	rec := make([]byte, 5+len(shBytes))
	rec[0] = tlsRecordTypeHandshake
	rec[1], rec[2] = 0x03, 0x03
	rec[3], rec[4] = byte(len(shBytes)>>8), byte(len(shBytes))
	copy(rec[5:], shBytes)

	tap := &renegTapConn{Conn: &stubConn{data: rec}}
	buf := make([]byte, 256)
	_, err = tap.Read(buf)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}

	if !tap.gotServerHello || !tap.serverSecureRenegotiation {
		t.Fatal("expected secure renegotiation extension to be captured")
	}

	ccs := []byte{tlsRecordTypeChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01}
	fin := []byte{tlsRecordTypeHandshake, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	if _, err = tap.Write(append(ccs, fin...)); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	if !bytes.Equal(tap.clientFinishedBody, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected captured finished body: %x", tap.clientFinishedBody)
	}
}
