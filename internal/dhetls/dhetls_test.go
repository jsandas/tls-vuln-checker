package dhetls_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls"
	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls/dhetest"
	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

func TestHandshakeAllSuitesAndVersions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		version uint16
		suite   uint16
		ems     bool
		ticket  []byte
		reqCert bool
		reneg   bool
	}{
		{name: "TLS12 AES-128-GCM", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, ems: true, ticket: []byte("ticket-128"), reneg: true},
		{name: "TLS12 AES-256-GCM SHA384", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, ems: true, reqCert: true, reneg: true},
		{name: "TLS12 ChaCha20", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, ems: false, reneg: true},
		{name: "TLS12 AES-128-CBC-SHA256", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, ems: true},
		{name: "TLS12 AES-256-CBC-SHA256", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256, ems: false},
		{name: "TLS12 AES-128-CBC-SHA", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ems: true},
		{name: "TLS11 AES-128-CBC-SHA", version: tls.VersionTLS11, suite: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ems: true},
		{name: "TLS10 AES-128-CBC-SHA", version: tls.VersionTLS10, suite: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ems: false, ticket: []byte("ticket-10")},
		{name: "TLS10 3DES-EDE-CBC-SHA", version: tls.VersionTLS10, suite: ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, ems: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()

			errCh := make(chan error, 1)
			go func() {
				defer serverConn.Close()
				_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
				sess, err := dhetest.Handshake(serverConn, dhetest.ServerConfig{
					Version:            tc.version,
					CipherSuite:        tc.suite,
					DisableEMS:         !tc.ems,
					DisableSecureReneg: !tc.reneg,
					RequestClientCert:  tc.reqCert,
					SessionTicket:      tc.ticket,
				})
				if err != nil {
					errCh <- err

					return
				}
				appRec, err := sess.Session.EncryptServerRecord(tlsutil.RecordTypeApplicationData, []byte("hello-dhe"))
				if err != nil {
					errCh <- err

					return
				}
				if _, err = serverConn.Write(appRec); err != nil {
					errCh <- err

					return
				}
				closeRec, err := sess.Session.EncryptServerRecord(tlsutil.RecordTypeAlert, []byte{tlsutil.AlertLevelWarning, 0})
				if err != nil {
					errCh <- err

					return
				}
				_, err = serverConn.Write(closeRec)
				errCh <- err
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			conn := dhetls.Client(clientConn, dhetls.Config{
				MinVersion:           tc.version,
				MaxVersion:           tc.version,
				ServerName:           "dh2048.badssl.com",
				CipherSuites:         []uint16{tc.suite},
				ExtendedMasterSecret: tc.ems,
				SecureRenegotiation:  tc.reneg,
				RequestSessionTicket: len(tc.ticket) > 0,
			})
			if err := conn.HandshakeContext(ctx); err != nil {
				t.Fatalf("HandshakeContext failed: %v", err)
			}

			if conn.Version() != tc.version || conn.CipherSuite() != tc.suite {
				t.Fatalf("unexpected negotiated params: version=0x%04x suite=0x%04x", conn.Version(), conn.CipherSuite())
			}
			if conn.ExtendedMasterSecret() != tc.ems {
				t.Fatalf("EMS mismatch: got %v want %v", conn.ExtendedMasterSecret(), tc.ems)
			}
			if conn.SecureRenegotiation() != tc.reneg {
				t.Fatalf("SecureRenegotiation mismatch: got %v want %v", conn.SecureRenegotiation(), tc.reneg)
			}
			if len(tc.ticket) > 0 && !bytes.Equal(conn.SessionTicket(), tc.ticket) {
				t.Fatalf("ticket mismatch: got %x want %x", conn.SessionTicket(), tc.ticket)
			}
			if len(conn.ClientVerifyData()) != 12 {
				t.Fatalf("expected 12-byte client verify_data, got %d", len(conn.ClientVerifyData()))
			}
			if conn.ClientSeq() != 1 || conn.ServerSeq() != 1 {
				t.Fatalf("expected seq (1,1), got (%d,%d)", conn.ClientSeq(), conn.ServerSeq())
			}

			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("ReadAll failed: %v", err)
			}
			if string(got) != "hello-dhe" {
				t.Fatalf("unexpected plaintext: %q", string(got))
			}

			if srvErr := <-errCh; srvErr != nil {
				t.Fatalf("server error: %v", srvErr)
			}
		})
	}
}

func TestHandshakeEncryptFinishedHookAndAlert(t *testing.T) {
	t.Parallel()

	t.Run("encrypt finished hook stops before server flight 2", func(t *testing.T) {
		t.Parallel()

		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()

		var sawCorrupt bool
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = dhetest.Handshake(serverConn, dhetest.ServerConfig{
				Version:               tls.VersionTLS12,
				CipherSuite:           ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
				StopAfterClientFinRec: true,
				OnClientFinished: func(_ net.Conn, _ *dhetls.RecordSession, recType uint8, payload []byte) error {
					sawCorrupt = recType == tlsutil.RecordTypeHandshake && len(payload) > 0 && payload[len(payload)-1] == 0xaa

					return nil
				},
			})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		var hookCalled bool
		conn := dhetls.Client(clientConn, dhetls.Config{
			MinVersion:           tls.VersionTLS12,
			MaxVersion:           tls.VersionTLS12,
			CipherSuites:         []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA},
			ExtendedMasterSecret: true,
			EncryptFinished: func(params dhetls.HandshakeParams, finishedPlaintext []byte) ([]byte, error) {
				hookCalled = true
				if params.Version != tls.VersionTLS12 || len(params.MasterSecret) != 48 || len(finishedPlaintext) != 16 {
					return nil, errors.New("unexpected handshake params")
				}

				return tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, []byte{0x01, 0x02, 0xaa})
			},
		})
		if err := conn.HandshakeContext(ctx); err != nil {
			t.Fatalf("HandshakeContext failed: %v", err)
		}
		<-done
		if !hookCalled || !sawCorrupt {
			t.Fatalf("expected hookCalled=true and sawCorrupt=true, got %v, %v", hookCalled, sawCorrupt)
		}
	})

	t.Run("server alert returns AlertError recognized by IsTLSAlert", func(t *testing.T) {
		t.Parallel()

		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()

		go func() {
			defer serverConn.Close()
			buf := make([]byte, 512)
			_, _ = serverConn.Read(buf)
			alert, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeAlert, tls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})
			_, _ = serverConn.Write(alert)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		conn := dhetls.Client(clientConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: dhetls.AllCipherSuites(),
		})
		err := conn.HandshakeContext(ctx)
		if err == nil || !tlsutil.IsTLSAlert(err) {
			t.Fatalf("expected TLS alert error, got %v", err)
		}
	})
}

func TestHelpers(t *testing.T) {
	t.Parallel()

	if len(dhetls.AllCipherSuites()) == 0 {
		t.Fatal("expected non-empty AllCipherSuites")
	}
	if len(dhetls.CipherSuitesForVersion(tls.VersionTLS10)) >= len(dhetls.CipherSuitesForVersion(tls.VersionTLS12)) {
		t.Fatal("expected TLS 1.2 to have more DHE suites than TLS 1.0")
	}
	if len(dhetls.CBCCipherSuitesForVersion(tls.VersionTLS12)) == 0 {
		t.Fatal("expected non-empty CBCCipherSuitesForVersion")
	}
	if !dhetls.IsSupportedSuite(ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA) || dhetls.IsSupportedSuite(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) {
		t.Fatal("unexpected IsSupportedSuite results")
	}
	if !dhetls.UsesSHA384PRF(ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384) || dhetls.UsesSHA384PRF(ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) {
		t.Fatal("unexpected UsesSHA384PRF results")
	}
}

func TestHandshakeDeadlines(t *testing.T) {
	t.Parallel()

	t.Run("preserves tighter socket deadline over long context", func(t *testing.T) {
		t.Parallel()

		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		go func() {
			buf := make([]byte, 512)
			_, _ = serverConn.Read(buf)
			// Stall without replying until client times out.
			time.Sleep(time.Second)
		}()

		if err := clientConn.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn := dhetls.Client(clientConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: dhetls.AllCipherSuites(),
		})
		start := time.Now()
		err := conn.HandshakeContext(ctx)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("expected tighter socket deadline to fire promptly, took %v", elapsed)
		}
	})

	t.Run("context deadline interrupts stalled server", func(t *testing.T) {
		t.Parallel()

		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		go func() {
			buf := make([]byte, 512)
			_, _ = serverConn.Read(buf)
			time.Sleep(time.Second)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		conn := dhetls.Client(clientConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: dhetls.AllCipherSuites(),
		})
		start := time.Now()
		err := conn.HandshakeContext(ctx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("expected context deadline to fire promptly, took %v", elapsed)
		}
	})
}

func TestHandshakeRejectsInvalidDHParams(t *testing.T) {
	t.Parallel()

	oversizedP := new(big.Int).SetBit(new(big.Int), 8192, 1)
	oversizedP.SetBit(oversizedP, 0, 1) // odd, 8193 bits

	evenP := big.NewInt(0x10002)
	validP := big.NewInt(0x10001)
	pMinusOne := new(big.Int).Sub(validP, big.NewInt(1))

	cases := []struct {
		name    string
		p       *big.Int
		g       *big.Int
		ys      *big.Int
		wantErr string
	}{
		{name: "oversized dh_p", p: oversizedP, g: big.NewInt(2), ys: big.NewInt(3), wantErr: "dh_p too large"},
		{name: "even dh_p", p: evenP, g: big.NewInt(2), ys: big.NewInt(3), wantErr: "even dh_p"},
		{name: "degenerate dh_g p-1", p: validP, g: pMinusOne, ys: big.NewInt(3), wantErr: "invalid dh_g"},
		{name: "degenerate dh_Ys p-1", p: validP, g: big.NewInt(2), ys: pMinusOne, wantErr: "invalid dh_Ys"},
	}

	writeVec := func(buf *bytes.Buffer, v *big.Int) {
		b := v.Bytes()
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(b)))
		buf.Write(lenBuf[:])
		buf.Write(b)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()

			go func() {
				defer serverConn.Close()
				_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
				buf := make([]byte, 1024)
				_, _ = serverConn.Read(buf)

				sh := &ftls.ServerHelloMsg{
					Vers:              ftls.VersionTLS12,
					Random:            make([]byte, 32),
					CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
					CompressionMethod: ftls.CompressionNone,
				}
				shBytes, err := sh.Marshal()
				if err != nil {
					return
				}
				shRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, shBytes)
				if err != nil {
					return
				}

				var skeBody bytes.Buffer
				writeVec(&skeBody, tc.p)
				writeVec(&skeBody, tc.g)
				writeVec(&skeBody, tc.ys)
				skeLen := skeBody.Len()
				skeMsg := make([]byte, 4+skeLen)
				skeMsg[0] = ftls.TypeServerKeyExchange
				skeMsg[1] = byte(skeLen >> 16)
				skeMsg[2] = byte(skeLen >> 8)
				skeMsg[3] = byte(skeLen)
				copy(skeMsg[4:], skeBody.Bytes())
				skeRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, skeMsg)
				if err != nil {
					return
				}

				shdRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, []byte{ftls.TypeServerHelloDone, 0, 0, 0})
				if err != nil {
					return
				}

				_, _ = serverConn.Write(append(append(shRec, skeRec...), shdRec...))
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			conn := dhetls.Client(clientConn, dhetls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
			})
			err := conn.HandshakeContext(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

type failNthWriteConn struct {
	net.Conn
	failAt   int
	writeErr error
	writes   int
}

func (c *failNthWriteConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes == c.failAt {
		return 0, c.writeErr
	}

	return c.Conn.Write(p)
}

func buildHandshakeRecord(t *testing.T, msgType uint8, body []byte) []byte {
	t.Helper()

	msg := make([]byte, 4+len(body))
	msg[0] = msgType
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)

	rec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, msg)
	if err != nil {
		t.Fatalf("BuildTLSRecord: %v", err)
	}

	return rec
}

func TestConnAccessorsDeadlinesAndReadEdgeCases(t *testing.T) {
	t.Parallel()

	dlErr := errors.New("deadline boom")
	stub := &testutil.StubConn{SetDeadlineErr: dlErr}
	raw := dhetls.Client(stub, dhetls.Config{})
	if raw.ClientSeq() != 0 || raw.ServerSeq() != 0 {
		t.Fatal("expected zero seq before handshake")
	}
	if raw.ClientLastCipherTail() != nil || raw.ServerLastCipherTail() != nil {
		t.Fatal("expected nil cipher tails before handshake")
	}
	if _, err := raw.Read(make([]byte, 8)); err == nil || !strings.Contains(err.Error(), "handshake not completed") {
		t.Fatalf("expected handshake not completed error, got %v", err)
	}
	if err := raw.SetDeadline(time.Now()); !errors.Is(err, dlErr) {
		t.Fatalf("expected SetDeadline error, got %v", err)
	}
	if err := raw.SetReadDeadline(time.Now()); err != nil {
		t.Fatalf("unexpected SetReadDeadline error: %v", err)
	}
	if err := raw.SetWriteDeadline(time.Now()); err != nil {
		t.Fatalf("unexpected SetWriteDeadline error: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("unexpected Close error: %v", err)
	}

	// Buffered reads across empty ApplicationData record, alerts, and decrypt failure.
	runReadCase := func(t *testing.T, send func(net.Conn, *dhetls.RecordSession), check func(*testing.T, *dhetls.Conn)) {
		t.Helper()

		cConn, sConn := net.Pipe()
		defer cConn.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			defer sConn.Close()
			_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
			sess, err := dhetest.Handshake(sConn, dhetest.ServerConfig{
				Version:     tls.VersionTLS12,
				CipherSuite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
			})
			if err != nil {
				return
			}
			send(sConn, sess.Session)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		conn := dhetls.Client(cConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		})
		if err := conn.HandshakeContext(ctx); err != nil {
			t.Fatalf("HandshakeContext: %v", err)
		}
		if len(conn.ClientLastCipherTail()) == 0 || len(conn.ServerLastCipherTail()) == 0 {
			t.Fatal("expected non-empty cipher tails after handshake")
		}
		check(t, conn)
		<-done
	}

	t.Run("empty record and chunked buffered read", func(t *testing.T) {
		t.Parallel()
		runReadCase(t, func(c net.Conn, s *dhetls.RecordSession) {
			empty, _ := s.EncryptServerRecord(tlsutil.RecordTypeApplicationData, nil)
			_, _ = c.Write(empty)
			data, _ := s.EncryptServerRecord(tlsutil.RecordTypeApplicationData, []byte("hello-buffered"))
			_, _ = c.Write(data)
		}, func(t *testing.T, conn *dhetls.Conn) {
			t.Helper()
			var got []byte
			buf := make([]byte, 4)
			for len(got) < len("hello-buffered") {
				n, err := conn.Read(buf)
				if err != nil {
					t.Fatalf("Read: %v", err)
				}
				got = append(got, buf[:n]...)
			}
			if string(got) != "hello-buffered" {
				t.Fatalf("got %q, want %q", string(got), "hello-buffered")
			}
			_, err := conn.Read(buf)
			if !errors.Is(err, io.EOF) {
				t.Fatalf("expected io.EOF on peer close, got %v", err)
			}
		})
	})

	t.Run("encrypted fatal alert", func(t *testing.T) {
		t.Parallel()
		runReadCase(t, func(c net.Conn, s *dhetls.RecordSession) {
			rec, _ := s.EncryptServerRecord(tlsutil.RecordTypeAlert, []byte{tlsutil.AlertLevelFatal, 40})
			_, _ = c.Write(rec)
		}, func(t *testing.T, conn *dhetls.Conn) {
			t.Helper()
			_, err := conn.Read(make([]byte, 8))
			var alertErr *tlsutil.AlertError
			if !errors.As(err, &alertErr) || alertErr.Malformed || alertErr.Description != 40 {
				t.Fatalf("expected AlertError(40), got %v", err)
			}
		})
	})

	t.Run("encrypted malformed alert", func(t *testing.T) {
		t.Parallel()
		runReadCase(t, func(c net.Conn, s *dhetls.RecordSession) {
			rec, _ := s.EncryptServerRecord(tlsutil.RecordTypeAlert, []byte{0x02})
			_, _ = c.Write(rec)
		}, func(t *testing.T, conn *dhetls.Conn) {
			t.Helper()
			_, err := conn.Read(make([]byte, 8))
			var alertErr *tlsutil.AlertError
			if !errors.As(err, &alertErr) || !alertErr.Malformed {
				t.Fatalf("expected malformed AlertError, got %v", err)
			}
		})
	})

	t.Run("corrupt encrypted record", func(t *testing.T) {
		t.Parallel()
		runReadCase(t, func(c net.Conn, _ *dhetls.RecordSession) {
			rec, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeApplicationData, tls.VersionTLS12, bytes.Repeat([]byte{0xff}, 32))
			_, _ = c.Write(rec)
		}, func(t *testing.T, conn *dhetls.Conn) {
			t.Helper()
			if _, err := conn.Read(make([]byte, 8)); err == nil {
				t.Fatal("expected decrypt error")
			}
		})
	})
}

func TestHandshakeConfigAndIOErrors(t *testing.T) {
	t.Parallel()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := dhetls.Client(&testutil.StubConn{}, dhetls.Config{}).HandshakeContext(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	if err := dhetls.Client(&testutil.StubConn{}, dhetls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
	}).HandshakeContext(context.Background()); err == nil {
		t.Fatal("expected invalid version config error")
	}

	writeErr := errors.New("write boom")
	if err := dhetls.Client(&testutil.StubConn{WriteErr: writeErr}, dhetls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
	}).HandshakeContext(context.Background()); !errors.Is(err, writeErr) {
		t.Fatalf("expected ClientHello write error, got %v", err)
	}

	t.Run("context cancel during ClientHello write", func(t *testing.T) {
		t.Parallel()
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		defer sConn.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		err := dhetls.Client(cConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		}).HandshakeContext(ctx)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("EncryptFinished hook error", func(t *testing.T) {
		t.Parallel()
		hookErr := errors.New("hook boom")
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		go func() {
			defer sConn.Close()
			_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
				Version:               tls.VersionTLS12,
				CipherSuite:           ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
				StopAfterClientFinRec: true,
			})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := dhetls.Client(cConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
			EncryptFinished: func(dhetls.HandshakeParams, []byte) ([]byte, error) {
				return nil, hookErr
			},
		}).HandshakeContext(ctx)
		if !errors.Is(err, hookErr) {
			t.Fatalf("expected hook error, got %v", err)
		}
	})

	t.Run("flight 2 write error", func(t *testing.T) {
		t.Parallel()
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		go func() {
			defer sConn.Close()
			_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
				Version:               tls.VersionTLS12,
				CipherSuite:           ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
				StopAfterClientFinRec: true,
			})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := dhetls.Client(&failNthWriteConn{Conn: cConn, failAt: 2, writeErr: writeErr}, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		}).HandshakeContext(ctx)
		if !errors.Is(err, writeErr) {
			t.Fatalf("expected flight 2 write error, got %v", err)
		}
	})

	t.Run("flight 2 closed early", func(t *testing.T) {
		t.Parallel()
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		go func() {
			defer sConn.Close()
			_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
				Version:               tls.VersionTLS12,
				CipherSuite:           ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
				StopAfterClientFinRec: true,
			})
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := dhetls.Client(cConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		}).HandshakeContext(ctx); err == nil {
			t.Fatal("expected EOF error reading flight 2")
		}
	})
}

func TestReadServerFlight1ValidationErrors(t *testing.T) {
	t.Parallel()

	marshalSH := func(t *testing.T, sh *ftls.ServerHelloMsg) []byte {
		t.Helper()
		b, err := sh.Marshal()
		if err != nil {
			t.Fatalf("ServerHello.Marshal: %v", err)
		}
		rec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, b)
		if err != nil {
			t.Fatalf("BuildTLSRecord: %v", err)
		}

		return rec
	}

	validSH := func() *ftls.ServerHelloMsg {
		return &ftls.ServerHelloMsg{
			Vers:              ftls.VersionTLS12,
			Random:            make([]byte, 32),
			CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
			CompressionMethod: ftls.CompressionNone,
		}
	}

	cases := []struct {
		name    string
		payload func(t *testing.T) []byte
		wantErr string
	}{
		{
			name: "duplicate ServerHello",
			payload: func(t *testing.T) []byte {
				sh := marshalSH(t, validSH())

				return append(append([]byte(nil), sh...), sh...)
			},
			wantErr: "duplicate ServerHello",
		},
		{
			name: "malformed ServerHello",
			payload: func(t *testing.T) []byte {
				return buildHandshakeRecord(t, ftls.TypeServerHello, []byte{0x03, 0x03})
			},
			wantErr: "failed to unmarshal ServerHello",
		},
		{
			name: "unsupported version",
			payload: func(t *testing.T) []byte {
				sh := validSH()
				sh.Vers = ftls.VersionTLS10

				return marshalSH(t, sh)
			},
			wantErr: "unsupported version",
		},
		{
			name: "unsupported compression",
			payload: func(t *testing.T) []byte {
				sh := validSH()
				sh.CompressionMethod = 1

				return marshalSH(t, sh)
			},
			wantErr: "unsupported compression",
		},
		{
			name: "unsupported cipher suite",
			payload: func(t *testing.T) []byte {
				sh := validSH()
				sh.CipherSuite = 0xffff

				return marshalSH(t, sh)
			},
			wantErr: "unsupported cipher suite",
		},
		{
			name: "ServerKeyExchange before ServerHello",
			payload: func(t *testing.T) []byte {
				return buildHandshakeRecord(t, ftls.TypeServerKeyExchange, []byte{0x00, 0x01, 0x05})
			},
			wantErr: "before ServerHello",
		},
		{
			name: "incomplete flight without ServerKeyExchange",
			payload: func(t *testing.T) []byte {
				return append(marshalSH(t, validSH()), buildHandshakeRecord(t, ftls.TypeServerHelloDone, nil)...)
			},
			wantErr: "incomplete ServerHello/ServerKeyExchange flight",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			payload := tc.payload(t)
			go func() {
				defer sConn.Close()
				_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = sConn.Read(make([]byte, 1024))
				_, _ = sConn.Write(payload)
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := dhetls.Client(cConn, dhetls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
			}).HandshakeContext(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestReadServerFlight2EdgeCases(t *testing.T) {
	t.Parallel()

	runFlight2 := func(t *testing.T, respond func(net.Conn, *dhetls.RecordSession), wantErr string, wantMalformed bool) {
		t.Helper()
		cConn, sConn := net.Pipe()
		defer cConn.Close()
		go func() {
			defer sConn.Close()
			_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
			srvSess, err := dhetest.Handshake(sConn, dhetest.ServerConfig{
				Version:               tls.VersionTLS12,
				CipherSuite:           ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
				StopAfterClientFinRec: true,
			})
			if err != nil {
				return
			}
			respond(sConn, srvSess.Session)
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := dhetls.Client(cConn, dhetls.Config{
			MinVersion:   tls.VersionTLS12,
			MaxVersion:   tls.VersionTLS12,
			CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256},
		}).HandshakeContext(ctx)
		if wantMalformed {
			var alertErr *tlsutil.AlertError
			if !errors.As(err, &alertErr) || !alertErr.Malformed {
				t.Fatalf("expected malformed AlertError, got %v", err)
			}

			return
		}
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("expected error containing %q, got %v", wantErr, err)
		}
	}

	t.Run("plaintext alert before CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, _ *dhetls.RecordSession) {
			rec, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeAlert, tls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})
			_, _ = c.Write(rec)
		}, "description=0x28", false)
	})

	t.Run("malformed plaintext alert before CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, _ *dhetls.RecordSession) {
			rec, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeAlert, tls.VersionTLS12, []byte{0x02})
			_, _ = c.Write(rec)
		}, "", true)
	})

	t.Run("plaintext alert after CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, _ *dhetls.RecordSession) {
			ccs, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
			alert, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeAlert, tls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 50})
			_, _ = c.Write(append(ccs, alert...))
		}, "description=0x32", false)
	})

	t.Run("corrupt encrypted record after CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, _ *dhetls.RecordSession) {
			ccs, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
			bad, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS12, bytes.Repeat([]byte{0xaa}, 32))
			_, _ = c.Write(append(ccs, bad...))
		}, "authentication failed", false)
	})

	t.Run("encrypted alert after CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, s *dhetls.RecordSession) {
			ccs, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
			alert, _ := s.EncryptServerRecord(tlsutil.RecordTypeAlert, []byte{tlsutil.AlertLevelFatal, 20})
			_, _ = c.Write(append(ccs, alert...))
		}, "description=0x14", false)
	})

	t.Run("encrypted malformed alert after CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, s *dhetls.RecordSession) {
			ccs, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
			alert, _ := s.EncryptServerRecord(tlsutil.RecordTypeAlert, []byte{0x02})
			_, _ = c.Write(append(ccs, alert...))
		}, "", true)
	})

	t.Run("unexpected handshake type after CCS", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, s *dhetls.RecordSession) {
			ccs, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
			msg := make([]byte, 16)
			msg[0] = ftls.TypeServerHello
			rec, _ := s.EncryptServerRecord(tlsutil.RecordTypeHandshake, msg)
			_, _ = c.Write(append(ccs, rec...))
		}, "expected server Finished", false)
	})

	t.Run("server Finished verify_data mismatch", func(t *testing.T) {
		t.Parallel()
		runFlight2(t, func(c net.Conn, s *dhetls.RecordSession) {
			ccs, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
			fin := append([]byte{ftls.TypeFinished, 0, 0, 12}, bytes.Repeat([]byte{0xde}, 12)...)
			rec, _ := s.EncryptServerRecord(tlsutil.RecordTypeHandshake, fin)
			_, _ = c.Write(append(ccs, rec...))
		}, "verify_data mismatch", false)
	})
}

func TestRecordLayerValidationAndErrors(t *testing.T) {
	t.Parallel()

	if dhetls.CipherSuitesForVersion(tls.VersionTLS13) != nil {
		t.Fatal("expected nil CipherSuitesForVersion for TLS 1.3")
	}
	if dhetls.CBCCipherSuitesForVersion(tls.VersionTLS13) != nil {
		t.Fatal("expected nil CBCCipherSuitesForVersion for TLS 1.3")
	}
	for _, id := range dhetls.CBCCipherSuitesForVersion(tls.VersionTLS10) {
		if id == ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 {
			t.Fatal("unexpected TLS 1.2-only CBC suite in TLS 1.0 list")
		}
	}

	if err := dhetls.TLSPRF(tls.VersionTLS13, false, make([]byte, 16), []byte("s"), []byte("l"), []byte("seed")); err == nil {
		t.Fatal("expected TLSPRF error for TLS 1.3")
	}
	if _, err := dhetls.TranscriptHash(tls.VersionTLS13, false, []byte("tr")); err == nil {
		t.Fatal("expected TranscriptHash error for TLS 1.3")
	}

	ms := bytes.Repeat([]byte{0x11}, 48)
	cr := bytes.Repeat([]byte{0x22}, 32)
	sr := bytes.Repeat([]byte{0x33}, 32)
	newSessErrors := []struct {
		name    string
		version uint16
		suite   uint16
		ms      []byte
		cr      []byte
		sr      []byte
	}{
		{name: "unsupported suite", version: tls.VersionTLS12, suite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ms: ms, cr: cr, sr: sr},
		{name: "tls12-only suite on tls10", version: tls.VersionTLS10, suite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, ms: ms, cr: cr, sr: sr},
		{name: "bad master secret length", version: tls.VersionTLS12, suite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, ms: ms[:10], cr: cr, sr: sr},
		{name: "unsupported version", version: 0x0300, suite: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ms: ms, cr: cr, sr: sr},
	}
	for _, tc := range newSessErrors {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := dhetls.NewRecordSession(tc.version, tc.suite, tc.ms, tc.cr, tc.sr); err == nil {
				t.Fatalf("expected NewRecordSession error for %s", tc.name)
			}
		})
	}

	gcmSess, err := dhetls.NewRecordSession(tls.VersionTLS12, ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, ms, cr, sr)
	if err != nil {
		t.Fatalf("NewRecordSession GCM: %v", err)
	}
	if _, err := gcmSess.DecryptServerRecord(tlsutil.RecordTypeApplicationData, []byte{0x01, 0x02}); err == nil {
		t.Fatal("expected short GCM record error")
	}
	if _, err := gcmSess.EncryptClientRecord(tlsutil.RecordTypeApplicationData, make([]byte, 65536)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected oversized GCM record error, got %v", err)
	}

	chachaSess, err := dhetls.NewRecordSession(tls.VersionTLS12, ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, ms, cr, sr)
	if err != nil {
		t.Fatalf("NewRecordSession ChaCha20: %v", err)
	}
	if _, err := chachaSess.DecryptServerRecord(tlsutil.RecordTypeApplicationData, []byte{0x01, 0x02}); err == nil {
		t.Fatal("expected short ChaCha20 record error")
	}

	cbc10Sess, err := dhetls.NewRecordSession(tls.VersionTLS10, ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ms, cr, sr)
	if err != nil {
		t.Fatalf("NewRecordSession CBC TLS 1.0: %v", err)
	}
	if _, err := cbc10Sess.DecryptServerRecord(tlsutil.RecordTypeApplicationData, []byte{0x01, 0x02, 0x03}); err == nil {
		t.Fatal("expected invalid TLS 1.0 CBC length error")
	}

	cbc12Sess, err := dhetls.NewRecordSession(tls.VersionTLS12, ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ms, cr, sr)
	if err != nil {
		t.Fatalf("NewRecordSession CBC TLS 1.2: %v", err)
	}
	if _, err := cbc12Sess.DecryptServerRecord(tlsutil.RecordTypeApplicationData, make([]byte, 16)); err == nil {
		t.Fatal("expected invalid TLS 1.2 CBC length error")
	}
	if _, err := cbc12Sess.EncryptClientRecord(tlsutil.RecordTypeApplicationData, make([]byte, 65536)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected oversized CBC record error, got %v", err)
	}
}
