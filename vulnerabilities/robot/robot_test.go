package robot

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestCheckPatchedAndOracleResponses(t *testing.T) {
	t.Parallel()

	t.Run("uniform alert is not vulnerable", func(t *testing.T) {
		t.Parallel()

		check := ROBOT{
			probeVector: func(context.Context, string, string, probeVector) (string, error) {
				return "alert:2:20", nil
			},
		}
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected %s, got %s", result.NotVulnerable, check.Vulnerable)
		}
	})

	t.Run("strong oracle is vulnerable", func(t *testing.T) {
		t.Parallel()

		check := ROBOT{
			probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
				if v == vectorValid {
					return "alert:2:20", nil
				}

				return "alert:2:47", nil
			},
		}
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable {
			t.Fatalf("expected %s, got %s", result.Vulnerable, check.Vulnerable)
		}
	})

	t.Run("weak oracle between malformed vectors is vulnerable", func(t *testing.T) {
		t.Parallel()

		check := ROBOT{
			probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
				if v == vectorBadBlockType {
					return "closed", nil
				}

				return "alert:2:20", nil
			},
		}
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != result.Vulnerable {
			t.Fatalf("expected %s, got %s", result.Vulnerable, check.Vulnerable)
		}
	})

	t.Run("non-RSA server returns no without error", func(t *testing.T) {
		t.Parallel()

		check := ROBOT{
			probeVector: func(context.Context, string, string, probeVector) (string, error) {
				return "", errRSANotSupported
			},
		}
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("expected nil error on non-RSA server, got %v", err)
		}
		if check.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected %s, got %s", result.NotVulnerable, check.Vulnerable)
		}
	})

	t.Run("transport error returns error", func(t *testing.T) {
		t.Parallel()

		check := ROBOT{
			probeVector: func(context.Context, string, string, probeVector) (string, error) {
				return "", errors.New("connection refused")
			},
		}
		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected transport error")
		}
		if check.Vulnerable != result.Error {
			t.Fatalf("expected %s, got %s", result.Error, check.Vulnerable)
		}
	})
}

func TestAllVectorsStrictlyLessThanModulus(t *testing.T) {
	t.Parallel()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	vectors := append([]probeVector{vectorValid}, allMalformedVectors...)
	for _, vec := range vectors {
		padded, err := buildPKCS1PaddedBlock(priv.Size(), ftls.VersionTLS12, vec)
		if err != nil {
			t.Fatalf("vector %d padding failed: %v", vec, err)
		}

		enc, err := rsaEncryptModN(&priv.PublicKey, padded)
		if err != nil {
			t.Fatalf("vector %d encrypt failed: %v", vec, err)
		}

		c := new(big.Int).SetBytes(enc)
		if c.Cmp(priv.N) >= 0 {
			t.Fatalf("vector %d produced ciphertext >= N", vec)
		}
	}
}

func TestBuildKeyExchangeFlightIncludesCCSAndFinished(t *testing.T) {
	t.Parallel()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	flight, err := buildKeyExchangeFlight(&priv.PublicKey, ftls.VersionTLS12, ftls.TLS_RSA_WITH_AES_128_GCM_SHA256, vectorValid)
	if err != nil {
		t.Fatalf("build flight: %v", err)
	}

	// Parse the 3 records: CKE (0x16), CCS (0x14), Finished (0x16).
	var types []uint8
	pos := 0
	for pos < len(flight) {
		types = append(types, flight[pos])
		length := int(binary.BigEndian.Uint16(flight[pos+3 : pos+5]))
		pos += 5 + length
	}

	if len(types) != 3 || types[0] != tlsutil.RecordTypeHandshake || types[1] != tlsutil.RecordTypeChangeCipherSpec || types[2] != tlsutil.RecordTypeHandshake {
		t.Fatalf("expected [Handshake, CCS, Handshake], got %v", types)
	}
}

func TestWaitForServerHandshakeReassemblesFragmentedCert(t *testing.T) {
	t.Parallel()

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       ftls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		CompressionMethod: ftls.CompressionNone,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	certPayload := make([]byte, 20)
	certMsg := make([]byte, 4+len(certPayload))
	certMsg[0] = handshakeTypeCertificate
	certMsg[3] = byte(len(certPayload))
	copy(certMsg[4:], certPayload)

	doneMsg := []byte{handshakeTypeServerDone, 0x00, 0x00, 0x00}
	stream := append(
		testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shBytes),
		append(
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, certMsg[:11]),
			append(
				testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, certMsg[11:]),
				testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, doneMsg)...,
			)...,
		)...,
	)

	info, err := waitForServerHandshake(context.Background(), &testutil.StubConn{Data: stream})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if info.cipherSuite != ftls.TLS_RSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("unexpected cipher suite: 0x%04x", info.cipherSuite)
	}

	if len(info.certMsg) != len(certMsg) {
		t.Fatalf("expected reassembled cert len %d, got %d", len(certMsg), len(info.certMsg))
	}
}

func TestExtractECDSACertReturnsNotSupported(t *testing.T) {
	t.Parallel()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}

	listLen := 3 + len(der)
	body := make([]byte, 3+listLen)
	body[0], body[1], body[2] = byte(listLen>>16), byte(listLen>>8), byte(listLen)
	body[3], body[4], body[5] = byte(len(der)>>16), byte(len(der)>>8), byte(len(der))
	copy(body[6:], der)

	certMsg := make([]byte, 4+len(body))
	certMsg[0] = handshakeTypeCertificate
	certMsg[1], certMsg[2], certMsg[3] = byte(len(body)>>16), byte(len(body)>>8), byte(len(body))
	copy(certMsg[4:], body)

	_, err = extractRSAPublicKey(certMsg)
	if !errors.Is(err, errRSANotSupported) {
		t.Fatalf("expected errRSANotSupported, got %v", err)
	}
}

func TestBuildClientHelloSNI(t *testing.T) {
	t.Parallel()

	hostHello, err := buildClientHello("example.com")
	if err != nil {
		t.Fatalf("buildClientHello host: %v", err)
	}
	if !containsBytes(hostHello, []byte("example.com")) {
		t.Fatal("expected SNI hostname in ClientHello")
	}

	ipHello, err := buildClientHello("127.0.0.1")
	if err != nil {
		t.Fatalf("buildClientHello ip: %v", err)
	}
	if containsBytes(ipHello, []byte("127.0.0.1")) {
		t.Fatal("expected IP literal to be omitted from SNI")
	}
}

func containsBytes(haystack, needle []byte) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}

	return false
}

func buildRSAServerHandshakeStream(t *testing.T) []byte {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "robot.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create rsa cert: %v", err)
	}

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       ftls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		CompressionMethod: ftls.CompressionNone,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	listLen := 3 + len(der)
	certBody := make([]byte, 3+listLen)
	certBody[0], certBody[1], certBody[2] = byte(listLen>>16), byte(listLen>>8), byte(listLen)
	certBody[3], certBody[4], certBody[5] = byte(len(der)>>16), byte(len(der)>>8), byte(len(der))
	copy(certBody[6:], der)

	certMsg := make([]byte, 4+len(certBody))
	certMsg[0] = handshakeTypeCertificate
	certMsg[1], certMsg[2], certMsg[3] = byte(len(certBody)>>16), byte(len(certBody)>>8), byte(len(certBody))
	copy(certMsg[4:], certBody)

	doneMsg := []byte{handshakeTypeServerDone, 0, 0, 0}
	ccs := testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})

	stream := append(testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shBytes), ccs...)
	stream = append(stream, testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, certMsg)...)
	stream = append(stream, testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, doneMsg)...)

	return stream
}

func TestProbeVectorSignatureAndErrors(t *testing.T) {
	t.Parallel()

	hs := buildRSAServerHandshakeStream(t)

	t.Run("alert closed timeout record and read error", func(t *testing.T) {
		t.Parallel()

		alert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 20})
		r := ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: append(append([]byte(nil), hs...), alert...)}, nil
			},
		}
		if sig, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); err != nil || sig != "alert:2:20" {
			t.Fatalf("expected alert:2:20, got (%q, %v)", sig, err)
		}

		r.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: append([]byte(nil), hs...)}, nil
		}
		if sig, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); err != nil || sig != "closed" {
			t.Fatalf("expected closed, got (%q, %v)", sig, err)
		}

		r.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: hs}, {Err: testutil.TimeoutErr{}}}}, nil
		}
		if sig, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); err != nil || sig != "timeout" {
			t.Fatalf("expected timeout, got (%q, %v)", sig, err)
		}

		otherRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, []byte{0x01, 0x02})
		r.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Data: append(append([]byte(nil), hs...), otherRec...)}, nil
		}
		if sig, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); err != nil || sig != "record:22" {
			t.Fatalf("expected record:22, got (%q, %v)", sig, err)
		}

		rdErr := errors.New("read boom")
		r.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: hs}, {Err: rdErr}}}, nil
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, rdErr) {
			t.Fatalf("expected read error, got %v", err)
		}
	})

	t.Run("dial starttls deadline write and handshake errors", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial boom")
		stlsErr := errors.New("starttls boom")
		dlErr := errors.New("deadline boom")
		wrErr := errors.New("write boom")

		r := ROBOT{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, dialErr }}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, dialErr) {
			t.Fatalf("expected dial error, got %v", err)
		}

		r = ROBOT{
			StartTLS:    func(context.Context, net.Conn, string) error { return stlsErr },
			DialContext: func(context.Context, string, string) (net.Conn, error) { return &testutil.StubConn{}, nil },
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, stlsErr) {
			t.Fatalf("expected starttls error, got %v", err)
		}

		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
			},
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, dlErr) {
			t.Fatalf("expected deadline error, got %v", err)
		}

		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{WriteErr: wrErr}, nil
			},
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, wrErr) {
			t.Fatalf("expected write error, got %v", err)
		}

		// Write EOF after handshake returns "closed".
		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &failSecondWriteConn{StubConn: testutil.StubConn{Data: hs}, err: io.EOF}, nil
			},
		}
		if sig, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); err != nil || sig != "closed" {
			t.Fatalf("expected closed on EOF write, got (%q, %v)", sig, err)
		}

		// Write non-closed error after handshake returns error.
		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &failSecondWriteConn{StubConn: testutil.StubConn{Data: hs}, err: wrErr}, nil
			},
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, wrErr) {
			t.Fatalf("expected write error on flight write, got %v", err)
		}

		// Alert during handshake -> errRSANotSupported.
		alert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})
		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: alert}, nil
			},
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, errRSANotSupported) {
			t.Fatalf("expected errRSANotSupported on alert, got %v", err)
		}

		// ServerHelloDone without Certificate -> errRSANotSupported.
		doneOnly := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, []byte{handshakeTypeServerDone, 0, 0, 0})
		if _, err := waitForServerHandshake(context.Background(), &testutil.StubConn{Data: doneOnly}); !errors.Is(err, errRSANotSupported) {
			t.Fatalf("expected errRSANotSupported without cert, got %v", err)
		}

		// SetDeadline error on second write (flight) and third write (read).
		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &failNthDeadlineConn{StubConn: testutil.StubConn{Data: hs}, failAt: 5, err: dlErr}, nil
			},
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, dlErr) {
			t.Fatalf("expected flight deadline error, got %v", err)
		}
		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &failNthDeadlineConn{StubConn: testutil.StubConn{Data: hs}, failAt: 6, err: dlErr}, nil
			},
		}
		if _, err := r.probeVectorSignature(context.Background(), "example.com", "443", vectorValid); !errors.Is(err, dlErr) {
			t.Fatalf("expected read deadline error, got %v", err)
		}

		// findDifferingPair with malformed-vs-malformed mismatch and uniform map.
		sigs := map[probeVector]string{
			vectorValid:        "alert:2:20",
			vectorWrongVersion: "alert:2:20",
			vectorMissingZero:  "alert:2:20",
			vectorWrongPMSLen:  "alert:2:20",
			vectorZeroInPrefix: "alert:2:20",
			vectorBadBlockType: "alert:2:20",
		}
		if _, _, ok := findDifferingPair(sigs); ok {
			t.Fatal("expected no differing pair")
		}
		sigs[vectorBadBlockType] = "closed"
		// Make valid match malformed so the malformed-vs-malformed branch runs only when valid equals base:
		sigs[vectorWrongVersion] = "alert:2:20"
		if _, _, ok := findDifferingPair(sigs); !ok {
			t.Fatal("expected differing pair")
		}

		// waitForServerHandshake deadline error and read error.
		if _, err := waitForServerHandshake(context.Background(), &testutil.StubConn{SetDeadlineErr: dlErr}); !errors.Is(err, dlErr) {
			t.Fatalf("expected handshake deadline error, got %v", err)
		}
		if _, err := waitForServerHandshake(context.Background(), &testutil.StubConn{ReadErr: io.EOF}); err == nil {
			t.Fatal("expected handshake EOF error")
		}

		// openAndReadServerHandshake with WriteErr.
		r = ROBOT{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{WriteErr: wrErr}, nil
			},
		}
		if _, _, err := r.openAndReadServerHandshake(context.Background(), "example.com", "443"); !errors.Is(err, wrErr) {
			t.Fatalf("expected ClientHello write error, got %v", err)
		}
	})
}

type failNthDeadlineConn struct {
	testutil.StubConn
	calls  int
	failAt int
	err    error
}

func (c *failNthDeadlineConn) SetDeadline(time.Time) error {
	c.calls++
	if c.calls >= c.failAt {
		return c.err
	}

	return nil
}

type failSecondWriteConn struct {
	testutil.StubConn
	writes int
	err    error
}

func (c *failSecondWriteConn) Write(p []byte) (int, error) {
	c.writes++
	if c.writes >= 2 {
		return 0, c.err
	}

	return len(p), nil
}

func TestCheckContextEdgeBranchesAndHelpers(t *testing.T) {
	t.Parallel()

	var zero ROBOT
	if zero.dialFunc() == nil || zero.startTLSFunc() == nil {
		t.Fatal("expected default dialFunc and startTLSFunc to be non-nil")
	}

	// errRSANotSupported on malformed vector -> notVulnerable.
	r := ROBOT{probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
		if v == vectorWrongVersion {
			return "", errRSANotSupported
		}

		return "alert:2:20", nil
	}}
	if err := r.Check("example.com", "443"); err != nil || r.Vulnerable != result.NotVulnerable {
		t.Fatalf("expected no on malformed errRSANotSupported, got (%s, %v)", r.Vulnerable, err)
	}

	// Transport error on malformed vector -> error.
	probeErr := errors.New("probe boom")
	r = ROBOT{probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
		if v == vectorWrongVersion {
			return "", probeErr
		}

		return "alert:2:20", nil
	}}
	if err := r.Check("example.com", "443"); !errors.Is(err, probeErr) || r.Vulnerable != result.Error {
		t.Fatalf("expected error on malformed probe, got (%s, %v)", r.Vulnerable, err)
	}

	// Confirmation A error.
	var calls atomic.Int32
	r = ROBOT{probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
		n := calls.Add(1)
		if n == 7 {
			return "", probeErr
		}
		if v == vectorValid {
			return "a", nil
		}

		return "b", nil
	}}
	if err := r.Check("example.com", "443"); !errors.Is(err, probeErr) || r.Vulnerable != result.Error {
		t.Fatalf("expected confirmA error, got (%s, %v)", r.Vulnerable, err)
	}

	// Confirmation B error.
	calls.Store(0)
	r = ROBOT{probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
		n := calls.Add(1)
		if n == 8 {
			return "", probeErr
		}
		if v == vectorValid {
			return "a", nil
		}

		return "b", nil
	}}
	if err := r.Check("example.com", "443"); !errors.Is(err, probeErr) || r.Vulnerable != result.Error {
		t.Fatalf("expected confirmB error, got (%s, %v)", r.Vulnerable, err)
	}

	// Transient mismatch clears on confirmation -> notVulnerable.
	calls.Store(0)
	r = ROBOT{probeVector: func(_ context.Context, _, _ string, v probeVector) (string, error) {
		n := calls.Add(1)
		if n <= 6 && v == vectorValid {
			return "a", nil
		}

		return "b", nil
	}}
	if err := r.Check("example.com", "443"); err != nil || r.Vulnerable != result.NotVulnerable {
		t.Fatalf("expected notVulnerable on transient mismatch, got (%s, %v)", r.Vulnerable, err)
	}

	// dummyFinishedLength branches.
	if dummyFinishedLength(ftls.VersionTLS12, ftls.TLS_RSA_WITH_AES_128_GCM_SHA256) != 40 ||
		dummyFinishedLength(ftls.VersionTLS12, ftls.TLS_RSA_WITH_AES_128_CBC_SHA256) != 80 ||
		dummyFinishedLength(ftls.VersionTLS10, ftls.TLS_RSA_WITH_AES_128_CBC_SHA256) != 64 ||
		dummyFinishedLength(ftls.VersionTLS12, ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA) != 48 ||
		dummyFinishedLength(ftls.VersionTLS10, ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA) != 40 ||
		dummyFinishedLength(ftls.VersionTLS12, ftls.TLS_RSA_WITH_AES_128_CBC_SHA) != 64 ||
		dummyFinishedLength(ftls.VersionTLS10, ftls.TLS_RSA_WITH_AES_128_CBC_SHA) != 48 {
		t.Fatal("unexpected dummyFinishedLength value")
	}

	// extractRSAPublicKey error cases.
	for _, msg := range [][]byte{
		{0x01, 0, 0, 0},
		{handshakeTypeCertificate, 0, 0, 20, 0, 0, 0},
		{handshakeTypeCertificate, 0, 0, 2, 0, 0},
		{handshakeTypeCertificate, 0, 0, 4, 0, 0, 1, 0},
		{handshakeTypeCertificate, 0, 0, 6, 0, 0, 3, 0, 0, 0},
		{handshakeTypeCertificate, 0, 0, 8, 0, 0, 5, 0, 0, 2, 0xde, 0xad},
	} {
		if _, err := extractRSAPublicKey(msg); err == nil {
			t.Fatalf("expected error for malformed cert msg %x", msg)
		}
	}

	// buildPKCS1PaddedBlock & rsaEncryptModN edge cases.
	if _, err := buildPKCS1PaddedBlock(32, ftls.VersionTLS12, vectorValid); err == nil {
		t.Fatal("expected error for small RSA modulus")
	}
	if _, err := buildPKCS1PaddedBlock(128, ftls.VersionTLS12, probeVector(99)); err == nil {
		t.Fatal("expected error for unknown vector")
	}
	if _, err := rsaEncryptModN(nil, []byte{1}); err == nil {
		t.Fatal("expected error for nil RSA public key")
	}
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	if _, err := rsaEncryptModN(&priv.PublicKey, new(big.Int).Add(priv.N, big.NewInt(5)).Bytes()); err != nil {
		t.Fatalf("expected m >= N reduction to succeed, got %v", err)
	}
}

func TestCheckConsistencyAndProfileBehavior(t *testing.T) {
	t.Parallel()

	var r ROBOT
	if err := r.CheckContext(context.Background(), "", "443"); err == nil || r.Status() != result.Error {
		t.Fatalf("expected empty host error, got err=%v status=%s", err, r.Status())
	}
	if err := r.CheckContext(context.Background(), "example.com", ""); err == nil || r.Status() != result.Error {
		t.Fatalf("expected empty port error, got err=%v status=%s", err, r.Status())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || r.Status() != result.Error {
		t.Fatalf("expected context.Canceled, got err=%v status=%s", err, r.Status())
	}
	if err := r.CheckWithProfile(ctx, &tlsprofile.Profile{Host: "example.com", Port: "443"}); !errors.Is(err, context.Canceled) || r.Status() != result.Error {
		t.Fatalf("expected context.Canceled from CheckWithProfile, got err=%v status=%s", err, r.Status())
	}
	if err := r.CheckWithProfile(context.Background(), nil); err == nil || r.Status() != result.Error {
		t.Fatalf("expected error for nil profile, got err=%v status=%s", err, r.Status())
	}
	if err := r.CheckWithProfile(context.Background(), &tlsprofile.Profile{Port: "443"}); err == nil || r.Status() != result.Error {
		t.Fatalf("expected error for empty host profile, got err=%v status=%s", err, r.Status())
	}
	if err := r.CheckWithProfile(context.Background(), &tlsprofile.Profile{Host: "example.com"}); err == nil || r.Status() != result.Error {
		t.Fatalf("expected error for empty port profile, got err=%v status=%s", err, r.Status())
	}

	// TLS 1.3-only profile short-circuits.
	probeCalled := false
	rProbe := ROBOT{
		probeVector: func(context.Context, string, string, probeVector) (string, error) {
			probeCalled = true

			return "alert:2:20", nil
		},
	}
	if err := rProbe.CheckWithProfile(context.Background(), &tlsprofile.Profile{
		Host:              "example.com",
		Port:              "443",
		SupportedVersions: []uint16{ftls.VersionTLS13},
	}); err != nil || rProbe.Status() != result.NotVulnerable || probeCalled {
		t.Fatalf("expected TLS 1.3 short-circuit, got err=%v status=%s called=%v", err, rProbe.Status(), probeCalled)
	}

	// Non-RSA leaf certificate short-circuits.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	ecCert := &x509.Certificate{PublicKey: &ecPriv.PublicKey}
	if err := rProbe.CheckWithProfile(context.Background(), &tlsprofile.Profile{
		Host:              "example.com",
		Port:              "443",
		SupportedVersions: []uint16{ftls.VersionTLS12},
		LeafCertificate:   ecCert,
	}); err != nil || rProbe.Status() != result.NotVulnerable || probeCalled {
		t.Fatalf("expected non-RSA short-circuit, got err=%v status=%s called=%v", err, rProbe.Status(), probeCalled)
	}

	// RSA leaf cert with NO static RSA suites listed in profile must NOT short-circuit.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	rsaCert := &x509.Certificate{PublicKey: &rsaPriv.PublicKey}
	rBuilder := ROBOT{
		Timeout: 250 * time.Millisecond,
		ProfileBuilder: func(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("expected deadline from Check")
			}

			return &tlsprofile.Profile{
				Host:              host,
				Port:              port,
				SupportedVersions: []uint16{ftls.VersionTLS12},
				SupportedCipherSuites: map[uint16][]uint16{
					ftls.VersionTLS12: {ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
				},
				LeafCertificate: rsaCert,
			}, nil
		},
		probeVector: func(context.Context, string, string, probeVector) (string, error) {
			probeCalled = true

			return "alert:2:20", nil
		},
	}
	if err := rBuilder.Check("example.com", "443"); err != nil || !probeCalled || rBuilder.Status() != result.NotVulnerable {
		t.Fatalf("expected probe to run without static RSA suite short-circuit, got err=%v called=%v status=%s", err, probeCalled, rBuilder.Status())
	}
}
