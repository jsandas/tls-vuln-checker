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

func buildRecord(recType uint8, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = recType
	binary.BigEndian.PutUint16(rec[1:3], ftls.VersionTLS12)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)

	return rec
}

func TestCheckPatchedAndOracleResponses(t *testing.T) {
	old := probeVectorFunc
	t.Cleanup(func() { probeVectorFunc = old })

	t.Run("uniform alert is not vulnerable", func(t *testing.T) {
		probeVectorFunc = func(context.Context, string, string, probeVector) (string, error) {
			return "alert:2:20", nil
		}

		var check ROBOT
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != notVulnerable {
			t.Fatalf("expected %s, got %s", notVulnerable, check.Vulnerable)
		}
	})

	t.Run("strong oracle is vulnerable", func(t *testing.T) {
		probeVectorFunc = func(_ context.Context, _, _ string, v probeVector) (string, error) {
			if v == vectorValid {
				return "alert:2:20", nil
			}

			return "alert:2:47", nil
		}

		var check ROBOT
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != vulnerable {
			t.Fatalf("expected %s, got %s", vulnerable, check.Vulnerable)
		}
	})

	t.Run("weak oracle between malformed vectors is vulnerable", func(t *testing.T) {
		probeVectorFunc = func(_ context.Context, _, _ string, v probeVector) (string, error) {
			if v == vectorBadBlockType {
				return "closed", nil
			}

			return "alert:2:20", nil
		}

		var check ROBOT
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if check.Vulnerable != vulnerable {
			t.Fatalf("expected %s, got %s", vulnerable, check.Vulnerable)
		}
	})

	t.Run("non-RSA server returns no without error", func(t *testing.T) {
		probeVectorFunc = func(context.Context, string, string, probeVector) (string, error) {
			return "", errRSANotSupported
		}

		var check ROBOT
		if err := check.Check("example.com", "443"); err != nil {
			t.Fatalf("expected nil error on non-RSA server, got %v", err)
		}
		if check.Vulnerable != notVulnerable {
			t.Fatalf("expected %s, got %s", notVulnerable, check.Vulnerable)
		}
	})

	t.Run("transport error returns error", func(t *testing.T) {
		probeVectorFunc = func(context.Context, string, string, probeVector) (string, error) {
			return "", errors.New("connection refused")
		}

		var check ROBOT
		if err := check.Check("example.com", "443"); err == nil {
			t.Fatal("expected transport error")
		}
		if check.Vulnerable != testFailed {
			t.Fatalf("expected %s, got %s", testFailed, check.Vulnerable)
		}
	})
}

func TestAllVectorsStrictlyLessThanModulus(t *testing.T) {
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

	if len(types) != 3 || types[0] != recordTypeHandshake || types[1] != recordTypeChangeCipherSpec || types[2] != recordTypeHandshake {
		t.Fatalf("expected [Handshake, CCS, Handshake], got %v", types)
	}
}

func TestWaitForServerHandshakeReassemblesFragmentedCert(t *testing.T) {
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
		buildRecord(recordTypeHandshake, shBytes),
		append(
			buildRecord(recordTypeHandshake, certMsg[:11]),
			append(
				buildRecord(recordTypeHandshake, certMsg[11:]),
				buildRecord(recordTypeHandshake, doneMsg)...,
			)...,
		)...,
	)

	info, err := waitForServerHandshake(context.Background(), &stubConn{data: stream})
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
