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
	"math/big"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/internal/result"
	"github.com/jsandas/tls-vuln-checker/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/internal/tlsutil"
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
