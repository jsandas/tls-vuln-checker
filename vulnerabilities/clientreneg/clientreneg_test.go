package clientreneg

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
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

func TestCheckModes(t *testing.T) {
	t.Parallel()

	t.Run("secure client initiated", func(t *testing.T) {
		t.Parallel()

		check := ClientInitiatedRenegotiation{
			probe: func(context.Context, string, string) (probeOutcome, error) {
				return probeOutcome{
					accepted:          true,
					secureReneg:       true,
					renegotiationMode: ModeSecureClientInitiated,
				}, nil
			},
		}

		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || !check.SecureRenegotiation || check.RenegotiationMode != ModeSecureClientInitiated {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("insecure client initiated", func(t *testing.T) {
		t.Parallel()

		check := ClientInitiatedRenegotiation{
			probe: func(context.Context, string, string) (probeOutcome, error) {
				return probeOutcome{
					accepted:          true,
					secureReneg:       false,
					renegotiationMode: ModeInsecureClientInitiated,
				}, nil
			},
		}

		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || check.SecureRenegotiation || check.RenegotiationMode != ModeInsecureClientInitiated {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		t.Parallel()

		check := ClientInitiatedRenegotiation{
			probe: func(context.Context, string, string) (probeOutcome, error) {
				return probeOutcome{accepted: false, secureReneg: true, renegotiationMode: ModeNone}, nil
			},
		}

		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || !check.SecureRenegotiation || check.RenegotiationMode != ModeNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("error", func(t *testing.T) {
		t.Parallel()

		check := ClientInitiatedRenegotiation{
			probe: func(context.Context, string, string) (probeOutcome, error) {
				return probeOutcome{}, errors.New("dial failed")
			},
		}

		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected error")
		}
		if check.Vulnerable != result.Error || check.RenegotiationMode != ModeNone {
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
	t.Parallel()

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
	t.Parallel()

	t.Run("accepts encrypted ServerHello split across records", func(t *testing.T) {
		t.Parallel()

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

		accepted, err := readRenegotiationReply(&testutil.StubConn{Data: append(rec1, rec2...)}, client)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !accepted {
			t.Fatal("expected renegotiation accepted=true")
		}
	})

	t.Run("rejects encrypted no_renegotiation alert", func(t *testing.T) {
		t.Parallel()

		client, server := makeSymmetricSessions(t, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
		alert, err := server.encryptRecord(tlsRecordTypeAlert, []byte{1, 100})
		if err != nil {
			t.Fatalf("encrypt alert: %v", err)
		}

		accepted, err := readRenegotiationReply(&testutil.StubConn{Data: alert}, client)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if accepted {
			t.Fatal("expected renegotiation accepted=false on alert")
		}
	})
}

func TestRenegTapConnCapturesExtensionAndFinished(t *testing.T) {
	t.Parallel()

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

	rec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shBytes)
	tap := &renegTapConn{Conn: &testutil.StubConn{Data: rec}}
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

type serverRenegTap struct {
	net.Conn
	serverEncrypted bool
	clientEncrypted bool
	serverSeq       uint64
	clientSeq       uint64
	serverRandom    []byte
	serverBuf       []byte
	serverHSBuf     []byte
	clientBuf       []byte
}

func (c *serverRenegTap) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.clientBuf = append(c.clientBuf, p[:n]...)
		for len(c.clientBuf) >= 5 {
			recType := c.clientBuf[0]
			length := int(binary.BigEndian.Uint16(c.clientBuf[3:5]))
			total := 5 + length
			if len(c.clientBuf) < total {
				break
			}
			if !c.clientEncrypted {
				if recType == tlsutil.RecordTypeChangeCipherSpec {
					c.clientEncrypted = true
				}
			} else {
				c.clientSeq++
			}
			c.clientBuf = c.clientBuf[total:]
		}
	}

	return n, err
}

func (c *serverRenegTap) Write(p []byte) (int, error) {
	c.serverBuf = append(c.serverBuf, p...)
	for len(c.serverBuf) >= 5 {
		recType := c.serverBuf[0]
		length := int(binary.BigEndian.Uint16(c.serverBuf[3:5]))
		total := 5 + length
		if len(c.serverBuf) < total {
			break
		}
		body := c.serverBuf[5:total]
		if !c.serverEncrypted {
			switch recType {
			case tlsutil.RecordTypeHandshake:
				c.serverHSBuf = append(c.serverHSBuf, body...)
				for len(c.serverHSBuf) >= 4 {
					msgType := c.serverHSBuf[0]
					msgLen := int(c.serverHSBuf[1])<<16 | int(c.serverHSBuf[2])<<8 | int(c.serverHSBuf[3])
					msgTotal := 4 + msgLen
					if len(c.serverHSBuf) < msgTotal {
						break
					}
					if msgType == ftls.TypeServerHello && msgLen >= 34 {
						c.serverRandom = append([]byte(nil), c.serverHSBuf[6:38]...)
					}
					c.serverHSBuf = c.serverHSBuf[msgTotal:]
				}
			case tlsutil.RecordTypeChangeCipherSpec:
				c.serverEncrypted = true
			}
		} else {
			c.serverSeq++
		}
		c.serverBuf = c.serverBuf[total:]
	}

	return c.Conn.Write(p)
}

func TestProbeRenegotiationEndToEnd(t *testing.T) {
	t.Parallel()

	cert := testutil.GenerateSelfSignedCert(t)

	t.Run("rejected by go tls server", func(t *testing.T) {
		t.Parallel()

		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

			srv := tls.Server(serverConn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
			})
			if err := srv.Handshake(); err != nil {
				return
			}
			buf := make([]byte, 1024)
			_, _ = srv.Read(buf)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		check := ClientInitiatedRenegotiation{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			},
		}

		err := check.CheckContext(ctx, "example.com", "443")
		<-done
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || !check.SecureRenegotiation || check.RenegotiationMode != ModeNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("accepted with encrypted server hello", func(t *testing.T) {
		t.Parallel()

		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))

			var keyLog tlsutil.LockedBuffer
			tap := &serverRenegTap{Conn: serverConn}
			srv := tls.Server(tap, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
				KeyLogWriter: &keyLog,
			})
			if err := srv.Handshake(); err != nil {
				return
			}

			// Read and decrypt the encrypted renegotiation ClientHello record.
			recType, _, recBody, err := tlsutil.ReadTLSRecord(serverConn)
			if err != nil {
				return
			}

			cr, ms, err := tlsutil.ParseKeyLogMasterSecret(keyLog.Bytes())
			if err != nil {
				return
			}

			srvSess, err := newRecordSession(tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, ms, cr, tap.serverRandom)
			if err != nil {
				return
			}
			srvSess.clientSeq = tap.clientSeq
			renegPT, err := srvSess.decryptClientRecordAtSeq(tap.clientSeq, recType, recBody)
			if err != nil {
				return
			}
			renegCH := &ftls.ClientHelloMsg{}
			if !renegCH.Unmarshal(renegPT) || !renegCH.ExtendedMasterSecret {
				return
			}
			// Swap server write keys into client encrypt fields.
			srvSess.clientKey, srvSess.serverKey = srvSess.serverKey, srvSess.clientKey
			srvSess.clientIV, srvSess.serverIV = srvSess.serverIV, srvSess.clientIV
			srvSess.clientMACKey, srvSess.serverMACKey = srvSess.serverMACKey, srvSess.clientMACKey
			srvSess.clientSeq = tap.serverSeq

			sh := &ftls.ServerHelloMsg{
				Vers:              ftls.VersionTLS12,
				Random:            make([]byte, 32),
				CipherSuite:       ftls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				CompressionMethod: ftls.CompressionNone,
			}
			shBytes, err := sh.Marshal()
			if err != nil {
				return
			}

			rec, err := srvSess.encryptRecord(tlsRecordTypeHandshake, shBytes)
			if err != nil {
				return
			}
			_, _ = serverConn.Write(rec)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		check := ClientInitiatedRenegotiation{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return clientConn, nil
			},
		}

		err := check.CheckContext(ctx, "example.com", "443")
		<-done
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable || !check.SecureRenegotiation || check.RenegotiationMode != ModeSecureClientInitiated {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("initial handshake alert returns not vulnerable", func(t *testing.T) {
		t.Parallel()

		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		check := ClientInitiatedRenegotiation{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: alert}, nil
			},
		}

		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("expected nil error on TLS alert, got %v", err)
		}
		if check.Vulnerable != result.NotVulnerable || check.RenegotiationMode != ModeNone {
			t.Fatalf("unexpected result: %+v", check)
		}
	})

	t.Run("error paths", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial boom")
		check := ClientInitiatedRenegotiation{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, dialErr
			},
		}
		if err := check.Check("example.com", "443"); !errors.Is(err, dialErr) {
			t.Fatalf("expected dial error, got %v", err)
		}

		stlsErr := errors.New("starttls boom")
		check = ClientInitiatedRenegotiation{
			StartTLS: func(context.Context, net.Conn, string) error {
				return stlsErr
			},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{}, nil
			},
		}
		if err := check.Check("example.com", "443"); !errors.Is(err, stlsErr) {
			t.Fatalf("expected starttls error, got %v", err)
		}

		check = ClientInitiatedRenegotiation{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{ReadErr: io.EOF}, nil
			},
		}
		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected handshake EOF error")
		}
	})

	t.Run("deadline and write errors after handshake", func(t *testing.T) {
		t.Parallel()

		runWithPostHandshakeErr := func(writeErr, deadlineErr error) (probeOutcome, error) {
			clientConn, serverConn := net.Pipe()
			stopServer := make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer serverConn.Close()
				_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
				srv := tls.Server(serverConn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS12,
					MaxVersion:   tls.VersionTLS12,
				})
				if srv.Handshake() == nil {
					<-stopServer
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			wrapped := &postHandshakeErrConn{Conn: clientConn, writeErr: writeErr, deadlineErr: deadlineErr}
			check := ClientInitiatedRenegotiation{
				StartTLS: testutil.NoopStartTLS,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return wrapped, nil
				},
			}
			outcome, err := check.probeRenegotiation(ctx, "example.com", "443")
			close(stopServer)
			<-done

			return outcome, err
		}

		if _, err := runWithPostHandshakeErr(nil, errors.New("deadline boom")); err == nil {
			t.Fatal("expected deadline error")
		}

		outcome, err := runWithPostHandshakeErr(io.EOF, nil)
		if err != nil || outcome.accepted || !outcome.secureReneg {
			t.Fatalf("expected clean non-accepted outcome on closed write, got (%+v, %v)", outcome, err)
		}

		if _, err := runWithPostHandshakeErr(errors.New("write boom"), nil); err == nil {
			t.Fatal("expected write error")
		}
	})
}

type postHandshakeErrConn struct {
	net.Conn
	writeErr        error
	deadlineErr     error
	handshakeDone   atomic.Bool
	readBuf         []byte
	serverEncrypted bool
}

func (c *postHandshakeErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.handshakeDone.Load() {
		c.readBuf = append(c.readBuf, p[:n]...)
		for len(c.readBuf) >= 5 {
			recType := c.readBuf[0]
			length := int(binary.BigEndian.Uint16(c.readBuf[3:5]))
			total := 5 + length
			if len(c.readBuf) < total {
				break
			}
			c.readBuf = c.readBuf[total:]
			if !c.serverEncrypted {
				if recType == tlsRecordTypeChangeCipherSpec {
					c.serverEncrypted = true
				}
			} else {
				c.handshakeDone.Store(true)
				c.readBuf = nil

				break
			}
		}
	}

	return n, err
}

func (c *postHandshakeErrConn) Write(p []byte) (int, error) {
	if c.handshakeDone.Load() && c.writeErr != nil {
		return 0, c.writeErr
	}

	return c.Conn.Write(p)
}

func (c *postHandshakeErrConn) SetDeadline(t time.Time) error {
	if c.handshakeDone.Load() && c.deadlineErr != nil {
		return c.deadlineErr
	}

	return c.Conn.SetDeadline(t)
}

func TestClientRenegHelpers(t *testing.T) {
	t.Parallel()

	var zero ClientInitiatedRenegotiation
	if zero.dialFunc() == nil || zero.startTLSFunc() == nil {
		t.Fatal("expected default dialFunc and startTLSFunc to be non-nil")
	}

	hello12, err := buildRenegotiationClientHello("example.com", ftls.VersionTLS12, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, true, true, bytes.Repeat([]byte{0x01}, 12))
	if err != nil || len(hello12) == 0 {
		t.Fatalf("buildRenegotiationClientHello TLS 1.2 failed: %v", err)
	}
	parsed12 := &ftls.ClientHelloMsg{}
	if !parsed12.Unmarshal(hello12) || !parsed12.ExtendedMasterSecret {
		t.Fatalf("expected TLS 1.2 renegotiation ClientHello to include EMS extension")
	}

	hello10, err := buildRenegotiationClientHello("127.0.0.1", ftls.VersionTLS10, ftls.TLS_RSA_WITH_AES_128_CBC_SHA, false, false, nil)
	if err != nil || len(hello10) == 0 {
		t.Fatalf("buildRenegotiationClientHello TLS 1.0 failed: %v", err)
	}
	parsed10 := &ftls.ClientHelloMsg{}
	if !parsed10.Unmarshal(hello10) || parsed10.ExtendedMasterSecret {
		t.Fatalf("expected TLS 1.0 renegotiation ClientHello to omit EMS extension")
	}

	// Verify renegTapConn captures ServerHello EMS flag accurately.
	for _, ems := range []bool{true, false} {
		sh := &ftls.ServerHelloMsg{
			Vers:                 ftls.VersionTLS12,
			Random:               make([]byte, 32),
			CipherSuite:          ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			CompressionMethod:    ftls.CompressionNone,
			ExtendedMasterSecret: ems,
		}
		shBytes, marshalErr := sh.Marshal()
		if marshalErr != nil {
			t.Fatalf("marshal ServerHello: %v", marshalErr)
		}
		tap := &renegTapConn{Conn: &testutil.StubConn{Data: testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shBytes)}}
		buf := make([]byte, 256)
		if _, readErr := tap.Read(buf); readErr != nil {
			t.Fatalf("tap.Read: %v", readErr)
		}
		if !tap.gotServerHello || tap.serverExtendedMasterSecret != ems {
			t.Fatalf("renegTapConn EMS mismatch: got (%v, %v), want (true, %v)", tap.gotServerHello, tap.serverExtendedMasterSecret, ems)
		}
	}

	client, server := makeSymmetricSessions(t, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
	badFin, err := client.encryptRecord(tlsRecordTypeHandshake, []byte{ftls.TypeClientHello, 0, 0, 1, 0})
	if err != nil {
		t.Fatalf("encrypt bad finished: %v", err)
	}
	if _, err := extractClientVerifyData(client, badFin[5:]); err == nil {
		t.Fatal("expected error for non-Finished message")
	}
	if _, err := extractClientVerifyData(client, []byte{0x00, 0x01}); err == nil {
		t.Fatal("expected decrypt error for truncated finished")
	}

	accepted, err := readRenegotiationReply(&testutil.StubConn{ReadErr: io.EOF}, client)
	if err != nil || accepted {
		t.Fatalf("expected (false, nil) on EOF, got (%v, %v)", accepted, err)
	}
	accepted, err = readRenegotiationReply(&testutil.StubConn{ReadErr: testutil.TimeoutErr{}}, client)
	if err != nil || accepted {
		t.Fatalf("expected (false, nil) on timeout, got (%v, %v)", accepted, err)
	}
	if _, err := readRenegotiationReply(&testutil.StubConn{ReadErr: errors.New("boom")}, client); err == nil {
		t.Fatal("expected read error")
	}

	badRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, bytes.Repeat([]byte{0xff}, 32))
	if _, err := readRenegotiationReply(&testutil.StubConn{Data: badRec}, client); err == nil {
		t.Fatal("expected decrypt error")
	}

	// Non-ServerHello handshake message before ServerHello is skipped cleanly.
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
	nonSH := []byte{ftls.TypeHelloRequest, 0, 0, 0}
	rec, err := server.encryptRecord(tlsRecordTypeHandshake, append(nonSH, shBytes...))
	if err != nil {
		t.Fatalf("encrypt combined handshake: %v", err)
	}
	accepted, err = readRenegotiationReply(&testutil.StubConn{Data: rec}, client)
	if err != nil || !accepted {
		t.Fatalf("expected (true, nil), got (%v, %v)", accepted, err)
	}
}

func TestCheckConsistencyAndProfileBehavior(t *testing.T) {
	t.Parallel()

	// Seed metadata then verify empty host/port and canceled ctx reset it.
	cr := ClientInitiatedRenegotiation{
		Vulnerable:          result.Vulnerable,
		SecureRenegotiation: true,
		RenegotiationMode:   ModeSecureClientInitiated,
	}
	if err := cr.CheckContext(context.Background(), "", "443"); err == nil || cr.Status() != result.Error || cr.SecureRenegotiation || cr.RenegotiationMode != ModeNone {
		t.Fatalf("expected reset error for empty host, got err=%v state=%+v", err, cr)
	}
	if err := cr.CheckContext(context.Background(), "example.com", ""); err == nil || cr.Status() != result.Error {
		t.Fatalf("expected error for empty port, got err=%v status=%s", err, cr.Status())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := cr.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || cr.Status() != result.Error || cr.RenegotiationMode != ModeNone {
		t.Fatalf("expected context.Canceled, got err=%v state=%+v", err, cr)
	}
	if err := cr.CheckWithProfile(ctx, &tlsprofile.Profile{Host: "example.com", Port: "443"}); !errors.Is(err, context.Canceled) || cr.Status() != result.Error {
		t.Fatalf("expected context.Canceled from CheckWithProfile, got err=%v status=%s", err, cr.Status())
	}
	if err := cr.CheckWithProfile(context.Background(), nil); err == nil || cr.Status() != result.Error || cr.RenegotiationMode != ModeNone {
		t.Fatalf("expected error for nil profile, got err=%v state=%+v", err, cr)
	}
	if err := cr.CheckWithProfile(context.Background(), &tlsprofile.Profile{Port: "443"}); err == nil || cr.Status() != result.Error || cr.RenegotiationMode != ModeNone {
		t.Fatalf("expected error for empty host profile, got err=%v state=%+v", err, cr)
	}
	if err := cr.CheckWithProfile(context.Background(), &tlsprofile.Profile{Host: "example.com"}); err == nil || cr.Status() != result.Error || cr.RenegotiationMode != ModeNone {
		t.Fatalf("expected error for empty port profile, got err=%v state=%+v", err, cr)
	}

	// TLS 1.3-only profile short-circuits without probing.
	probeCalled := false
	crProbe := ClientInitiatedRenegotiation{
		probe: func(context.Context, string, string) (probeOutcome, error) {
			probeCalled = true

			return probeOutcome{accepted: true, secureReneg: true, renegotiationMode: ModeSecureClientInitiated}, nil
		},
	}
	if err := crProbe.CheckWithProfile(context.Background(), &tlsprofile.Profile{
		Host:              "example.com",
		Port:              "443",
		SupportedVersions: []uint16{ftls.VersionTLS13},
	}); err != nil || crProbe.Status() != result.NotVulnerable || crProbe.RenegotiationMode != ModeNone || probeCalled {
		t.Fatalf("expected TLS 1.3 short-circuit, got err=%v state=%+v called=%v", err, crProbe, probeCalled)
	}

	// TLS 1.2 profile via ProfileBuilder delegates without recursion and applies Timeout.
	crBuilder := ClientInitiatedRenegotiation{
		Timeout: 250 * time.Millisecond,
		ProfileBuilder: func(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("expected deadline from Check")
			}

			return &tlsprofile.Profile{
				Host:              host,
				Port:              port,
				SupportedVersions: []uint16{ftls.VersionTLS12},
			}, nil
		},
		probe: func(context.Context, string, string) (probeOutcome, error) {
			probeCalled = true

			return probeOutcome{accepted: true, secureReneg: true, renegotiationMode: ModeSecureClientInitiated}, nil
		},
	}
	if err := crBuilder.Check("example.com", "443"); err != nil || !probeCalled || crBuilder.Status() != result.Vulnerable || crBuilder.RenegotiationMode != ModeSecureClientInitiated {
		t.Fatalf("expected vulnerable via ProfileBuilder, got err=%v called=%v state=%+v", err, probeCalled, crBuilder)
	}
}

func TestDHEOnlyRenegotiationFallback(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name               string
		disableSecureReneg bool
		disableEMS         bool
		acceptReneg        bool
		wantStatus         string
		wantSecure         bool
		wantMode           string
	}{
		{name: "secure accepted", disableSecureReneg: false, acceptReneg: true, wantStatus: result.Vulnerable, wantSecure: true, wantMode: ModeSecureClientInitiated},
		{name: "insecure accepted", disableSecureReneg: true, acceptReneg: true, wantStatus: result.Vulnerable, wantSecure: false, wantMode: ModeInsecureClientInitiated},
		{name: "no ems accepted", disableSecureReneg: false, disableEMS: true, acceptReneg: true, wantStatus: result.Vulnerable, wantSecure: true, wantMode: ModeSecureClientInitiated},
		{name: "rejected", disableSecureReneg: false, acceptReneg: false, wantStatus: result.NotVulnerable, wantSecure: true, wantMode: ModeNone},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var emsMismatch atomic.Bool
			check := ClientInitiatedRenegotiation{
				StartTLS: testutil.NoopStartTLS,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					cConn, sConn := net.Pipe()
					go func() {
						defer sConn.Close()
						_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
						srvSess, err := dhetest.Handshake(sConn, dhetest.ServerConfig{
							Version:            tls.VersionTLS12,
							CipherSuite:        ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
							DisableSecureReneg: tc.disableSecureReneg,
							DisableEMS:         tc.disableEMS,
						})
						if err != nil {
							return
						}
						recType, _, body, err := tlsutil.ReadTLSRecord(sConn)
						if err != nil {
							return
						}
						renegPT, err := srvSess.Session.DecryptClientRecord(recType, body)
						if err != nil {
							return
						}
						renegCH := &ftls.ClientHelloMsg{}
						if !renegCH.Unmarshal(renegPT) || renegCH.ExtendedMasterSecret != srvSess.ExtendedMasterSecret {
							emsMismatch.Store(true)

							return
						}
						if tc.acceptReneg {
							sh := &ftls.ServerHelloMsg{
								Vers:              ftls.VersionTLS12,
								Random:            make([]byte, 32),
								CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
								CompressionMethod: ftls.CompressionNone,
							}
							shBytes, marshalErr := sh.Marshal()
							if marshalErr != nil {
								return
							}
							rec, encErr := srvSess.Session.EncryptServerRecord(tlsRecordTypeHandshake, shBytes)
							if encErr == nil {
								_, _ = sConn.Write(rec)
							}

							return
						}
						alertRec, encErr := srvSess.Session.EncryptServerRecord(tlsRecordTypeAlert, []byte{1, 100})
						if encErr == nil {
							_, _ = sConn.Write(alertRec)
						}
					}()

					return cConn, nil
				},
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			if err := check.CheckContext(ctx, "dh2048.badssl.com", "443"); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if emsMismatch.Load() {
				t.Fatal("renegotiation ClientHello EMS extension did not match initial session")
			}
			if check.Vulnerable != tc.wantStatus || check.SecureRenegotiation != tc.wantSecure || check.RenegotiationMode != tc.wantMode {
				t.Fatalf("unexpected outcome: got (%s, %v, %s), want (%s, %v, %s)",
					check.Vulnerable, check.SecureRenegotiation, check.RenegotiationMode,
					tc.wantStatus, tc.wantSecure, tc.wantMode)
			}
		})
	}
}
