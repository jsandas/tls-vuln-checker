package poodleactive

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

var (
	testRSACertOnce   sync.Once
	testRSACert       tls.Certificate
	testRSACertErr    error
	testECDSACertOnce sync.Once
	testECDSACert     tls.Certificate
	testECDSACertErr  error
)

func newSelfSignedRSACert(t *testing.T) tls.Certificate {
	t.Helper()

	testRSACertOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			testRSACertErr = err

			return
		}

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "poodleactive.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}

		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			testRSACertErr = err

			return
		}

		testRSACert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}
	})

	if testRSACertErr != nil {
		t.Fatalf("failed to generate RSA test certificate: %v", testRSACertErr)
	}

	return testRSACert
}

func newSelfSignedECDSACert(t *testing.T) tls.Certificate {
	t.Helper()

	testECDSACertOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			testECDSACertErr = err

			return
		}

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "poodleactive-ecdsa.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}

		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			testECDSACertErr = err

			return
		}

		testECDSACert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}
	})

	if testECDSACertErr != nil {
		t.Fatalf("failed to generate ECDSA test certificate: %v", testECDSACertErr)
	}

	return testECDSACert
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return false }

type dummyAddr string

func (d dummyAddr) Network() string { return "pipe" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	reader  io.Reader
	readErr error
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}

	if c.reader == nil {
		return 0, io.EOF
	}

	return c.reader.Read(p)
}

func (c *stubConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

func noopStartTLS(context.Context, net.Conn, string) error { return nil }

func TestCBCRecordLayerRoundTripAndVectors(t *testing.T) {
	cases := []struct {
		name    string
		version uint16
		suite   uint16
	}{
		{"tls12_aes128_sha", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		{"tls12_aes128_sha256", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256},
		{"tls12_aes256_sha", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA},
		{"tls12_3des_sha", tls.VersionTLS12, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
		{"tls11_aes128_sha", tls.VersionTLS11, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		{"tls10_aes128_sha", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
	}

	masterSecret := bytes.Repeat([]byte{0x42}, 48)
	clientRandom := bytes.Repeat([]byte{0x11}, 32)
	serverRandom := bytes.Repeat([]byte{0x22}, 32)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientSess, err := newCBCSession(tc.version, tc.suite, masterSecret, clientRandom, serverRandom)
			if err != nil {
				t.Fatalf("newCBCSession client failed: %v", err)
			}

			inspectorSess, err := newCBCSession(tc.version, tc.suite, masterSecret, clientRandom, serverRandom)
			if err != nil {
				t.Fatalf("newCBCSession inspector failed: %v", err)
			}

			// Encrypt and decrypt two consecutive valid records to verify seq & TLS 1.0 IV chaining.
			for i, msg := range [][]byte{[]byte("first record"), []byte("GET / HTTP/1.0\r\n\r\n")} {
				rec, encErr := clientSess.encryptRecord(tlsRecordTypeApplicationData, msg, VectorValid)
				if encErr != nil {
					t.Fatalf("encrypt valid record %d failed: %v", i, encErr)
				}

				got, decErr := inspectorSess.decryptClientRecord(rec[0], rec[5:])
				if decErr != nil {
					t.Fatalf("decrypt valid record %d failed: %v", i, decErr)
				}

				if !bytes.Equal(got, msg) {
					t.Fatalf("round-trip mismatch: got %q, want %q", got, msg)
				}
			}

			vectors := []struct {
				vec     ProbeVector
				wantPad bool
				wantMAC bool
			}{
				{VectorValid, true, true},
				{VectorValidMACInvalidPadBytes, false, true},
				{VectorInvalidMACValidPad, true, false},
				{VectorInvalidMACInvalidPadBytes, false, false},
				{VectorInvalidMACInvalidPadLen, false, false},
			}

			for _, v := range vectors {
				enc, err := newCBCSession(tc.version, tc.suite, masterSecret, clientRandom, serverRandom)
				if err != nil {
					t.Fatalf("newCBCSession enc failed: %v", err)
				}

				dec, err := newCBCSession(tc.version, tc.suite, masterSecret, clientRandom, serverRandom)
				if err != nil {
					t.Fatalf("newCBCSession dec failed: %v", err)
				}

				rec, err := enc.encryptRecord(tlsRecordTypeApplicationData, []byte("GET / HTTP/1.0\r\n\r\n"), v.vec)
				if err != nil {
					t.Fatalf("encrypt vector %d failed: %v", v.vec, err)
				}

				res := inspectClientCBCRecord(t, dec, rec[0], rec[5:])
				if res.validPad != v.wantPad || res.validMAC != v.wantMAC {
					t.Fatalf("vector %d: got (pad=%v, mac=%v), want (pad=%v, mac=%v)",
						v.vec, res.validPad, res.validMAC, v.wantPad, v.wantMAC)
				}
			}
		})
	}
}

func TestRealPatchedGoTLSServer(t *testing.T) {
	rsaCert := newSelfSignedRSACert(t)
	ecdsaCert := newSelfSignedECDSACert(t)

	cases := []struct {
		name    string
		version uint16
		suite   uint16
		cert    tls.Certificate
	}{
		{"tls12_ecdhe_rsa_aes128_sha", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, rsaCert},
		{"tls12_ecdhe_rsa_aes128_sha256", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, rsaCert},
		{"tls12_ecdhe_ecdsa_aes256_sha", tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, ecdsaCert},
		{"tls12_rsa_aes128_sha", tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_CBC_SHA, rsaCert},
		{"tls12_rsa_3des_sha", tls.VersionTLS12, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, rsaCert},
		{"tls11_ecdhe_rsa_aes128_sha", tls.VersionTLS11, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, rsaCert},
		{"tls10_ecdhe_rsa_aes128_sha", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, rsaCert},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srvCfg := &tls.Config{
				Certificates: []tls.Certificate{tc.cert},
				MinVersion:   tc.version,
				MaxVersion:   tc.version,
				CipherSuites: []uint16{tc.suite},
			}

			var wg sync.WaitGroup
			t.Cleanup(wg.Wait)

			prober := &Prober{
				StartTLS:    noopStartTLS,
				Timeout:     5 * time.Second,
				ReadTimeout: 1 * time.Second,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					clientConn, serverConn := net.Pipe()
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer serverConn.Close()

						_ = serverConn.SetDeadline(time.Now().Add(4 * time.Second))
						srv := tls.Server(serverConn, srvCfg)
						if err := srv.Handshake(); err != nil {
							return
						}

						buf := make([]byte, 1024)
						_, _ = srv.Read(buf)
					}()

					return clientConn, nil
				},
			}

			target := probeTarget{version: tc.version, cipherSuites: []uint16{tc.suite}}
			behavior, pinned, err := prober.runAppDataProbe(context.Background(), "127.0.0.1", "443", target, VectorInvalidMACValidPad)
			if err != nil {
				t.Fatalf("runAppDataProbe failed: %v", err)
			}

			if !behavior.AlertDecrypted || behavior.RecordType != tlsRecordTypeAlert || behavior.AlertLevel != alertLevelFatal || behavior.AlertDescription != 20 {
				t.Fatalf("expected decrypted fatal bad_record_mac (2:20), got %+v", behavior)
			}

			if pinned.version != tc.version || len(pinned.cipherSuites) != 1 || pinned.cipherSuites[0] != tc.suite {
				t.Fatalf("unexpected pinned target: %+v", pinned)
			}

			profile := &tlsprofile.Profile{
				Host:              "127.0.0.1",
				Port:              "443",
				SupportedVersions: []uint16{tc.version},
				SupportedCipherSuites: map[uint16][]uint16{
					tc.version: {tc.suite},
				},
			}

			for _, kind := range []OracleKind{KindPOODLETLS, KindZombiePOODLE, KindGOLDENDOODLE, KindSleepingPOODLE} {
				detected, checkErr := prober.CheckVariant(context.Background(), "127.0.0.1", "443", profile, kind)
				if checkErr != nil {
					t.Fatalf("%s check failed: %v", kind, checkErr)
				}

				if detected {
					t.Fatalf("%s falsely flagged patched Go crypto/tls.Server as vulnerable", kind)
				}
			}
		})
	}
}

type simServerMode int

const (
	modePatched simServerMode = iota
	modePOODLETLS
	modeZombiePOODLE
	modeGOLDENDOODLE
	modeSleepingPOODLEAlert
	modeSleepingPOODLEAccept
	modePOODLETLSSilent
)

func TestOracleClassificationMatrix(t *testing.T) {
	modes := []struct {
		name string
		mode simServerMode
		want map[OracleKind]bool
	}{
		{
			name: "patched",
			mode: modePatched,
			want: map[OracleKind]bool{
				KindPOODLETLS:      false,
				KindZombiePOODLE:   false,
				KindGOLDENDOODLE:   false,
				KindSleepingPOODLE: false,
			},
		},
		{
			name: "poodle_tls",
			mode: modePOODLETLS,
			want: map[OracleKind]bool{
				KindPOODLETLS:      true,
				KindZombiePOODLE:   false,
				KindGOLDENDOODLE:   false,
				KindSleepingPOODLE: false,
			},
		},
		{
			name: "zombie_poodle",
			mode: modeZombiePOODLE,
			want: map[OracleKind]bool{
				KindPOODLETLS:      false,
				KindZombiePOODLE:   true,
				KindGOLDENDOODLE:   false,
				KindSleepingPOODLE: false,
			},
		},
		{
			name: "golden_doodle",
			mode: modeGOLDENDOODLE,
			want: map[OracleKind]bool{
				KindPOODLETLS:      false,
				KindZombiePOODLE:   false,
				KindGOLDENDOODLE:   true,
				KindSleepingPOODLE: false,
			},
		},
		{
			name: "sleeping_poodle_alert",
			mode: modeSleepingPOODLEAlert,
			want: map[OracleKind]bool{
				KindPOODLETLS:      false,
				KindZombiePOODLE:   false,
				KindGOLDENDOODLE:   false,
				KindSleepingPOODLE: true,
			},
		},
		{
			name: "sleeping_poodle_accept",
			mode: modeSleepingPOODLEAccept,
			want: map[OracleKind]bool{
				KindPOODLETLS:      false,
				KindZombiePOODLE:   false,
				KindGOLDENDOODLE:   false,
				KindSleepingPOODLE: true,
			},
		},
		{
			name: "poodle_tls_silent_non_http",
			mode: modePOODLETLSSilent,
			want: map[OracleKind]bool{
				KindPOODLETLS:      true,
				KindZombiePOODLE:   false,
				KindGOLDENDOODLE:   false,
				KindSleepingPOODLE: false,
			},
		},
	}

	cert := newSelfSignedRSACert(t)
	profile := &tlsprofile.Profile{
		Host:              "127.0.0.1",
		Port:              "443",
		SupportedVersions: []uint16{tls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			tls.VersionTLS12: {tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
		},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			var wg sync.WaitGroup
			t.Cleanup(wg.Wait)

			prober := &Prober{
				StartTLS:    noopStartTLS,
				Timeout:     5 * time.Second,
				ReadTimeout: 150 * time.Millisecond,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					clientConn, serverConn := net.Pipe()
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer serverConn.Close()
						serveSimulatedCBCServer(t, serverConn, cert, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tc.mode)
					}()

					return clientConn, nil
				},
			}

			for _, kind := range []OracleKind{KindPOODLETLS, KindZombiePOODLE, KindGOLDENDOODLE, KindSleepingPOODLE} {
				got, err := prober.CheckVariant(context.Background(), "127.0.0.1", "443", profile, kind)
				if err != nil {
					t.Fatalf("%s failed: %v", kind, err)
				}

				if got != tc.want[kind] {
					t.Fatalf("mode %s, kind %s: got %v, want %v", tc.name, kind, got, tc.want[kind])
				}
			}
		})
	}
}

func TestReadServerBehaviorErrorsAndClassification(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		got, err := readServerBehavior(&stubConn{readErr: timeoutErr{}}, nil, false)
		if err != nil || !got.TimedOut {
			t.Fatalf("expected timeout behavior, got (%+v, %v)", got, err)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"eof", io.EOF},
		{"unexpected_eof", io.ErrUnexpectedEOF},
		{"conn_reset", syscall.ECONNRESET},
		{"epipe", syscall.EPIPE},
		{"net_closed", net.ErrClosed},
		{"op_err_reset", &net.OpError{Op: "read", Err: syscall.ECONNRESET}},
	} {
		t.Run("closed_"+tc.name, func(t *testing.T) {
			got, err := readServerBehavior(&stubConn{readErr: tc.err}, nil, false)
			if err != nil || !got.ConnectionClosed {
				t.Fatalf("expected closed behavior for %s, got (%+v, %v)", tc.name, got, err)
			}
		})
	}

	t.Run("undecryptable_encrypted_alert_errors", func(t *testing.T) {
		masterSecret := bytes.Repeat([]byte{0x01}, 48)
		clientRandom := bytes.Repeat([]byte{0x02}, 32)
		serverRandom := bytes.Repeat([]byte{0x03}, 32)
		sess, err := newCBCSession(tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_CBC_SHA, masterSecret, clientRandom, serverRandom)
		if err != nil {
			t.Fatalf("newCBCSession failed: %v", err)
		}

		// Craft an encrypted alert record with bogus ciphertext (>= 32 bytes) so it cannot be treated as plaintext.
		bogusPayload := bytes.Repeat([]byte{0xab}, 48)
		rec := tlsRecord(tlsRecordTypeAlert, tls.VersionTLS12, bogusPayload)
		if _, err := readServerBehavior(&stubConn{reader: bytes.NewReader(rec)}, sess, true); err == nil {
			t.Fatal("expected error when encrypted alert cannot be decrypted")
		}
	})
}

func TestContextCancellationAndDialErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	prober := &Prober{
		StartTLS: noopStartTLS,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("should not dial canceled ctx")
		},
	}

	if _, err := prober.CheckPOODLETLS(ctx, "127.0.0.1", "443", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	dialErr := errors.New("dial boom")
	prober2 := &Prober{
		StartTLS: noopStartTLS,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, dialErr
		},
	}

	if _, err := prober2.CheckGOLDENDOODLE(context.Background(), "127.0.0.1", "443", nil); !errors.Is(err, dialErr) {
		t.Fatalf("expected dial error, got %v", err)
	}

	startTLSErr := errors.New("starttls boom")
	prober3 := &Prober{
		StartTLS: func(context.Context, net.Conn, string) error {
			return startTLSErr
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{}, nil
		},
	}

	if _, err := prober3.CheckZombiePOODLE(context.Background(), "127.0.0.1", "443", nil); !errors.Is(err, startTLSErr) {
		t.Fatalf("expected starttls error, got %v", err)
	}
}

func TestSelectProbeTargetsAndHelpers(t *testing.T) {
	profile := &tlsprofile.Profile{
		SupportedVersions: []uint16{tls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			tls.VersionTLS12: {tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA},
		},
	}

	targets := selectProbeTargets(profile)
	if len(targets) != 1 || targets[0].version != tls.VersionTLS12 ||
		len(targets[0].cipherSuites) != 1 || targets[0].cipherSuites[0] != tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA {
		t.Fatalf("unexpected matched targets: %+v", targets)
	}

	// Non-Go suite in profile falls back to Go-supported CBC suites for that version.
	dheOnly := &tlsprofile.Profile{
		SupportedVersions: []uint16{tls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			tls.VersionTLS12: {0x0033},
		},
	}

	fallbackTargets := selectProbeTargets(dheOnly)
	if len(fallbackTargets) != 1 || len(fallbackTargets[0].cipherSuites) == 0 {
		t.Fatalf("expected Go CBC fallback targets, got %+v", fallbackTargets)
	}

	if serverNameFromHost("127.0.0.1") != "" || serverNameFromHost("::1") != "" || serverNameFromHost("example.com") != "example.com" {
		t.Fatal("unexpected serverNameFromHost results")
	}

	if KindPOODLETLS.String() == "" || KindZombiePOODLE.String() == "" || KindGOLDENDOODLE.String() == "" || KindSleepingPOODLE.String() == "" {
		t.Fatal("expected non-empty OracleKind strings")
	}
}

type recordInspection struct {
	validPad bool
	validMAC bool
}

func inspectClientCBCRecord(t *testing.T, sess *cbcSession, recType uint8, payload []byte) recordInspection {
	t.Helper()

	return inspectClientCBCRecordNoT(sess, recType, payload)
}

func inspectClientCBCRecordNoT(sess *cbcSession, recType uint8, payload []byte) recordInspection {

	blockSize := sess.spec.blockSize
	var iv []byte
	var ct []byte
	if sess.version == tls.VersionTLS10 {
		iv = sess.clientIV
		ct = payload
	} else {
		iv = payload[:blockSize]
		ct = payload[blockSize:]
	}

	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(sess.clientBlock, iv).CryptBlocks(pt, ct)

	padLen := int(pt[len(pt)-1])
	padTotal := padLen + 1
	validPad := padTotal+sess.spec.macLen <= len(pt)
	if validPad {
		padStart := len(pt) - padTotal
		for _, b := range pt[padStart:] {
			if b != byte(padLen) {
				validPad = false

				break
			}
		}
	}

	// For non-final padding byte corruption, padLen itself is valid so we can still verify the MAC.
	validMAC := false
	if padTotal+sess.spec.macLen <= len(pt) {
		padStart := len(pt) - padTotal
		contentEnd := padStart - sess.spec.macLen
		content := pt[:contentEnd]
		gotMAC := pt[contentEnd:padStart]
		wantMAC, err := sess.computeMAC(sess.clientMACKey, sess.clientSeq, recType, sess.version, content)
		if err == nil && hmac.Equal(gotMAC, wantMAC) {
			validMAC = true
		}
	}

	return recordInspection{validPad: validPad, validMAC: validMAC}
}

type serverTapConn struct {
	net.Conn
	version             uint16
	suite               uint16
	keyLog              *lockedBuffer
	serverRandom        []byte
	clientEncrypted     bool
	serverEncrypted     bool
	clientSeq           uint64
	serverSeq           uint64
	clientRecordBuf     []byte
	serverRecordBuf     []byte
	serverHandshakeBuf  []byte
	interceptFinished   bool
	finishedIntercepted bool
	capturedFinishedRec []byte
	capturedFinishedTyp uint8
	onBadFinished       func(insp recordInspection)
}

func (c *serverTapConn) Read(p []byte) (int, error) {
	if c.interceptFinished {
		if len(c.clientRecordBuf) < 5 {
			tmp := make([]byte, 4096)
			n, err := c.Conn.Read(tmp)
			if n > 0 {
				c.clientRecordBuf = append(c.clientRecordBuf, tmp[:n]...)
			}
			if err != nil && len(c.clientRecordBuf) < 5 {
				return 0, err
			}
		}

		if c.clientEncrypted && len(c.clientRecordBuf) >= 5 {
			recType := c.clientRecordBuf[0]
			length := int(binary.BigEndian.Uint16(c.clientRecordBuf[3:5]))
			recTotal := 5 + length
			for len(c.clientRecordBuf) < recTotal {
				tmp := make([]byte, 4096)
				n, err := c.Conn.Read(tmp)
				if n > 0 {
					c.clientRecordBuf = append(c.clientRecordBuf, tmp[:n]...)
				}
				if err != nil && len(c.clientRecordBuf) < recTotal {
					return 0, err
				}
			}

			recBody := append([]byte(nil), c.clientRecordBuf[5:recTotal]...)
			if c.onBadFinished != nil && c.keyLog != nil {
				clientRandom, masterSecret, parseErr := parseKeyLogMasterSecret(c.keyLog.Bytes())
				if parseErr == nil {
					sess, sessErr := newCBCSession(c.version, c.suite, masterSecret, clientRandom, c.serverRandom)
					if sessErr == nil {
						insp := inspectClientCBCRecordNoT(sess, recType, recBody)
						if insp.validMAC && insp.validPad {
							// Valid ClientFinished: let real crypto/tls.Server complete the handshake.
							c.interceptFinished = false
							c.clientSeq++
							n := copy(p, c.clientRecordBuf[:recTotal])
							c.clientRecordBuf = c.clientRecordBuf[n:]

							return n, nil
						}
					}
				}
			}

			c.capturedFinishedTyp = recType
			c.capturedFinishedRec = recBody
			c.clientRecordBuf = c.clientRecordBuf[recTotal:]
			c.finishedIntercepted = true

			return 0, errFinishedIntercepted
		}

		if len(c.clientRecordBuf) >= 5 {
			recType := c.clientRecordBuf[0]
			length := int(binary.BigEndian.Uint16(c.clientRecordBuf[3:5]))
			recTotal := 5 + length
			if len(c.clientRecordBuf) >= recTotal {
				n := copy(p, c.clientRecordBuf[:recTotal])
				if n == recTotal && recType == tlsRecordTypeChangeCipherSpec {
					c.clientEncrypted = true
				}
				c.clientRecordBuf = c.clientRecordBuf[n:]

				return n, nil
			}
		}

		n := copy(p, c.clientRecordBuf)
		c.clientRecordBuf = c.clientRecordBuf[n:]

		return n, nil
	}

	if len(c.clientRecordBuf) > 0 {
		n := copy(p, c.clientRecordBuf)
		c.clientRecordBuf = c.clientRecordBuf[n:]

		return n, nil
	}

	n, err := c.Conn.Read(p)
	if n > 0 {
		c.clientRecordBuf = append(c.clientRecordBuf, p[:n]...)
		for len(c.clientRecordBuf) >= 5 {
			recType := c.clientRecordBuf[0]
			length := int(binary.BigEndian.Uint16(c.clientRecordBuf[3:5]))
			recTotal := 5 + length
			if len(c.clientRecordBuf) < recTotal {
				break
			}

			if !c.clientEncrypted {
				if recType == tlsRecordTypeChangeCipherSpec {
					c.clientEncrypted = true
				}
			} else {
				c.clientSeq++
			}

			c.clientRecordBuf = c.clientRecordBuf[recTotal:]
		}
	}

	return n, err
}

func (c *serverTapConn) Write(p []byte) (int, error) {
	c.serverRecordBuf = append(c.serverRecordBuf, p...)
	for len(c.serverRecordBuf) >= 5 {
		recType := c.serverRecordBuf[0]
		length := int(binary.BigEndian.Uint16(c.serverRecordBuf[3:5]))
		recTotal := 5 + length
		if len(c.serverRecordBuf) < recTotal {
			break
		}

		recBody := c.serverRecordBuf[5:recTotal]
		if !c.serverEncrypted {
			switch recType {
			case tlsRecordTypeHandshake:
				c.serverHandshakeBuf = append(c.serverHandshakeBuf, recBody...)
				for len(c.serverHandshakeBuf) >= 4 {
					msgType := c.serverHandshakeBuf[0]
					msgLen := int(c.serverHandshakeBuf[1])<<16 | int(c.serverHandshakeBuf[2])<<8 | int(c.serverHandshakeBuf[3])
					msgTotal := 4 + msgLen
					if len(c.serverHandshakeBuf) < msgTotal {
						break
					}

					body := c.serverHandshakeBuf[4:msgTotal]
					if msgType == tlsHandshakeTypeServerHello && len(body) >= 34 {
						c.serverRandom = append([]byte(nil), body[2:34]...)
					}

					c.serverHandshakeBuf = c.serverHandshakeBuf[msgTotal:]
				}
			case tlsRecordTypeChangeCipherSpec:
				c.serverEncrypted = true
			}
		} else {
			c.serverSeq++
		}

		c.serverRecordBuf = c.serverRecordBuf[recTotal:]
	}

	return c.Conn.Write(p)
}

func serveSimulatedCBCServer(
	t *testing.T,
	rawConn net.Conn,
	cert tls.Certificate,
	version, suite uint16,
	mode simServerMode,
) {
	t.Helper()

	_ = rawConn.SetDeadline(time.Now().Add(4 * time.Second))
	var keyLog lockedBuffer
	interceptFin := mode == modeSleepingPOODLEAlert || mode == modeSleepingPOODLEAccept
	tap := &serverTapConn{
		Conn:              rawConn,
		version:           version,
		suite:             suite,
		keyLog:            &keyLog,
		interceptFinished: interceptFin,
		onBadFinished:     func(recordInspection) {},
	}

	srv := tls.Server(tap, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   version,
		MaxVersion:   version,
		CipherSuites: []uint16{suite},
		KeyLogWriter: &keyLog,
	})

	err := srv.Handshake()
	if tap.finishedIntercepted {

		clientRandom, masterSecret, parseErr := parseKeyLogMasterSecret(keyLog.Bytes())
		if parseErr != nil {
			return
		}

		sess, sessErr := newCBCSession(version, suite, masterSecret, clientRandom, tap.serverRandom)
		if sessErr != nil {
			return
		}

		insp := inspectClientCBCRecord(t, sess, tap.capturedFinishedTyp, tap.capturedFinishedRec)
		if mode == modeSleepingPOODLEAccept && insp.validMAC && !insp.validPad {
			_, _ = rawConn.Write(tlsRecord(tlsRecordTypeChangeCipherSpec, version, []byte{0x01}))

			return
		}

		if mode == modeSleepingPOODLEAlert && !insp.validPad {
			_, _ = rawConn.Write(tlsRecord(tlsRecordTypeAlert, version, []byte{alertLevelFatal, 21}))

			return
		}

		_, _ = rawConn.Write(tlsRecord(tlsRecordTypeAlert, version, []byte{alertLevelFatal, 20}))

		return
	}

	if err != nil {
		return
	}

	header := make([]byte, 5)
	if _, err := io.ReadFull(rawConn, header); err != nil {
		return
	}

	length := int(binary.BigEndian.Uint16(header[3:5]))
	body := make([]byte, length)
	if _, err := io.ReadFull(rawConn, body); err != nil {
		return
	}

	clientRandom, masterSecret, err := parseKeyLogMasterSecret(keyLog.Bytes())
	if err != nil {
		return
	}

	sess, err := newCBCSession(version, suite, masterSecret, clientRandom, tap.serverRandom)
	if err != nil {
		return
	}

	sess.syncPostHandshakeState(tap.clientSeq, tap.serverSeq, nil, nil)
	insp := inspectClientCBCRecord(t, sess, header[0], body)

	sendEncryptedAlert := func(desc uint8) {
		rec, encErr := encryptServerRecord(sess, tlsRecordTypeAlert, []byte{alertLevelFatal, desc})
		if encErr == nil {
			_, _ = rawConn.Write(rec)
		}
	}

	sendEncryptedHTTP := func() {
		rec, encErr := encryptServerRecord(sess, tlsRecordTypeApplicationData, []byte("HTTP/1.0 200 OK\r\n\r\n"))
		if encErr == nil {
			_, _ = rawConn.Write(rec)
		}
	}

	switch mode {
	case modePOODLETLS:
		if insp.validMAC {
			sendEncryptedHTTP()
		} else {
			sendEncryptedAlert(20)
		}
	case modePOODLETLSSilent:
		if insp.validMAC {
			time.Sleep(300 * time.Millisecond)
		} else {
			sendEncryptedAlert(20)
		}
	case modeZombiePOODLE:
		if insp.validMAC && !insp.validPad {
			sendEncryptedAlert(21)
		} else {
			sendEncryptedAlert(20)
		}
	case modeGOLDENDOODLE:
		if !insp.validPad {
			sendEncryptedAlert(21)
		} else {
			sendEncryptedAlert(20)
		}
	default:
		sendEncryptedAlert(20)
	}
}

func encryptServerRecord(sess *cbcSession, recType uint8, content []byte) ([]byte, error) {
	mac, err := sess.computeMAC(sess.serverMACKey, sess.serverSeq, recType, sess.version, content)
	if err != nil {
		return nil, err
	}

	blockSize := sess.spec.blockSize
	rem := (len(content) + len(mac) + 1) % blockSize
	padLen := (blockSize - rem) % blockSize
	totalLen := len(content) + len(mac) + padLen + 1

	plaintext := make([]byte, totalLen)
	copy(plaintext, content)
	copy(plaintext[len(content):], mac)
	for i := len(content) + len(mac); i < totalLen; i++ {
		plaintext[i] = byte(padLen)
	}

	iv := make([]byte, blockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}

	ct := make([]byte, totalLen)
	cipher.NewCBCEncrypter(sess.serverBlock, iv).CryptBlocks(ct, plaintext)
	payload := append(iv, ct...)
	sess.serverSeq++

	return tlsRecord(recType, sess.version, payload), nil
}

func tlsRecord(recordType uint8, version uint16, payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = recordType
	binary.BigEndian.PutUint16(record[1:3], version)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)

	return record
}
