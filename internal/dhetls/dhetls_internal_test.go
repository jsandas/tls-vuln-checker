package dhetls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"math/big"
	"strings"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"
)

func TestNormalizeConfig(t *testing.T) {
	t.Parallel()

	minVer, maxVer, offered, err := normalizeConfig(Config{})
	if err != nil {
		t.Fatalf("unexpected error for zero config: %v", err)
	}
	if minVer != tls.VersionTLS10 || maxVer != tls.VersionTLS12 {
		t.Fatalf("unexpected default version range: 0x%04x..0x%04x", minVer, maxVer)
	}
	if len(offered) != len(CipherSuitesForVersion(tls.VersionTLS12)) {
		t.Fatalf("unexpected default suite count: got %d want %d", len(offered), len(CipherSuitesForVersion(tls.VersionTLS12)))
	}

	invalidRanges := []struct {
		name string
		cfg  Config
	}{
		{name: "below TLS 1.0", cfg: Config{MinVersion: ftls.VersionSSL30, MaxVersion: tls.VersionTLS12}},
		{name: "above TLS 1.2", cfg: Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}},
		{name: "min greater than max", cfg: Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS11}},
	}
	for _, tc := range invalidRanges {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, _, err := normalizeConfig(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Duplicates, unknown suites, and TLS 1.2-only suites under TLS 1.1 are filtered out.
	_, _, offered, err = normalizeConfig(Config{
		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS11,
		CipherSuites: []uint16{
			ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, // tls12Only
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
			ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, // duplicate
		},
	})
	if err != nil {
		t.Fatalf("unexpected error filtering suites: %v", err)
	}
	if len(offered) != 1 || offered[0] != ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA {
		t.Fatalf("unexpected filtered suites: %x", offered)
	}

	// All configured suites filtered out yields an error.
	if _, _, _, err := normalizeConfig(Config{
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, 0xffff},
	}); err == nil || !strings.Contains(err.Error(), "no supported DHE cipher suites") {
		t.Fatalf("expected no supported suites error, got %v", err)
	}
}

func TestInternalDHAndTranscriptHelpers(t *testing.T) {
	t.Parallel()

	dhCases := []struct {
		name string
		body []byte
	}{
		{name: "truncated dh_p length", body: []byte{0x00}},
		{name: "zero dh_p length", body: []byte{0x00, 0x00}},
		{name: "truncated dh_p body", body: []byte{0x00, 0x04, 0x01, 0x02}},
		{name: "truncated dh_g", body: []byte{0x00, 0x01, 0x05}},
		{name: "truncated dh_Ys", body: []byte{0x00, 0x01, 0x05, 0x00, 0x01, 0x02}},
		{name: "p <= 2", body: []byte{0x00, 0x01, 0x02, 0x00, 0x01, 0x02, 0x00, 0x01, 0x02}},
	}
	for _, tc := range dhCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, _, _, err := parseServerDHParams(tc.body); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	if _, _, err := computeDHExchange(big.NewInt(3), big.NewInt(2), big.NewInt(2)); err == nil || !strings.Contains(err.Error(), "dh_p too small") {
		t.Fatalf("expected dh_p too small error, got %v", err)
	}

	if _, err := buildClientKeyExchange(make([]byte, 0x10000)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected client DH public value too large error, got %v", err)
	}

	if _, err := deriveMasterSecret(0x0300, false, make([]byte, 48), make([]byte, 32), make([]byte, 32), true, []byte("tr")); err == nil {
		t.Fatal("expected deriveMasterSecret error for unsupported version (EMS)")
	}
	if _, err := deriveMasterSecret(0x0300, false, make([]byte, 48), make([]byte, 32), make([]byte, 32), false, []byte("tr")); err == nil {
		t.Fatal("expected deriveMasterSecret error for unsupported version (non-EMS)")
	}

	if _, err := computeVerifyData(0x0300, false, make([]byte, 48), []byte("client finished"), []byte("tr")); err == nil {
		t.Fatal("expected computeVerifyData error for unsupported version")
	}

	if got := parseNewSessionTicket([]byte{0x00, 0x01, 0x02}); got != nil {
		t.Fatalf("expected nil for short ticket body, got %x", got)
	}
	if got := parseNewSessionTicket([]byte{0, 0, 0, 1, 0, 0}); got != nil {
		t.Fatalf("expected nil for zero ticket length, got %x", got)
	}
	if got := parseNewSessionTicket([]byte{0, 0, 0, 1, 0, 10, 0xaa, 0xbb}); got != nil {
		t.Fatalf("expected nil for truncated ticket, got %x", got)
	}
}

func TestInternalRecordLayerEdgeCases(t *testing.T) {
	t.Parallel()

	dst := []byte{0x01, 0x02}
	if got := copyTail(dst, nil); !bytes.Equal(got, dst) {
		t.Fatalf("expected copyTail on empty body to preserve dst, got %x", got)
	}

	badSess := &RecordSession{version: tls.VersionTLS12, spec: suiteSpec{mode: cipherMode(99)}}
	if _, err := badSess.EncryptClientRecord(0x17, []byte("hi")); err == nil || !strings.Contains(err.Error(), "unknown cipher mode") {
		t.Fatalf("expected unknown cipher mode error on encrypt, got %v", err)
	}
	if _, err := badSess.DecryptClientRecord(0x17, []byte("hi")); err == nil || !strings.Contains(err.Error(), "unknown cipher mode") {
		t.Fatalf("expected unknown cipher mode error on decrypt, got %v", err)
	}

	sess, err := NewRecordSession(tls.VersionTLS12, ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, bytes.Repeat([]byte{0x11}, 48), bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatalf("NewRecordSession: %v", err)
	}

	encryptCraftedCBC := func(pt []byte) []byte {
		block, cipherErr := aes.NewCipher(sess.serverKey)
		if cipherErr != nil {
			t.Fatalf("NewCipher: %v", cipherErr)
		}
		iv := bytes.Repeat([]byte{0x44}, 16)
		ct := make([]byte, len(pt))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, pt)

		return append(iv, ct...)
	}

	// Invalid padding length (last byte = 0xff exceeds plaintext length).
	badLen := bytes.Repeat([]byte{0x00}, 31)
	badLen = append(badLen, 0xff)
	if _, err := sess.DecryptServerRecord(0x17, encryptCraftedCBC(badLen)); err == nil || !strings.Contains(err.Error(), "padding length") {
		t.Fatalf("expected invalid cbc padding length error, got %v", err)
	}

	// Invalid padding bytes (last two bytes are 0x00, 0x01 instead of 0x01, 0x01).
	badBytes := bytes.Repeat([]byte{0x00}, 31)
	badBytes = append(badBytes, 0x01)
	if _, err := sess.DecryptServerRecord(0x17, encryptCraftedCBC(badBytes)); err == nil || !strings.Contains(err.Error(), "padding bytes") {
		t.Fatalf("expected invalid cbc padding bytes error, got %v", err)
	}

	// Valid padding bytes (0x01, 0x01) over a wrong MAC.
	badMAC := bytes.Repeat([]byte{0xaa}, 30)
	badMAC = append(badMAC, 0x01, 0x01)
	if _, err := sess.DecryptServerRecord(0x17, encryptCraftedCBC(badMAC)); err == nil || !strings.Contains(err.Error(), "record mac") {
		t.Fatalf("expected invalid tls record mac error, got %v", err)
	}
}
