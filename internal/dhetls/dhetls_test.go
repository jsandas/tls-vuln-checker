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
