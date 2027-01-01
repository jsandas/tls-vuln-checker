package poodleactive

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //gosec:disable G502 -- 3DES is intentionally required to probe legacy TLS 1.0-1.2 CBC cipher suites.
	"crypto/hmac"
	"crypto/md5" //gosec:disable G501 -- MD5 is intentionally required for the TLS 1.0/1.1 PRF (RFC 4346 Section 5).
	"crypto/rand"
	"crypto/sha1" //gosec:disable G505 -- SHA-1 is intentionally required for the TLS 1.0/1.1 PRF and HMAC-SHA1 CBC suites.
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"

	"github.com/jsandas/tls-simulator/ftls"
)

// ProbeVector selects the cryptographic MAC/padding construction for an encrypted CBC record.
type ProbeVector int

const (
	// VectorValid produces a properly padded record with a valid MAC.
	VectorValid ProbeVector = iota
	// VectorValidMACInvalidPadBytes keeps the MAC valid and corrupts a non-final padding byte.
	VectorValidMACInvalidPadBytes
	// VectorInvalidMACValidPad keeps padding valid and corrupts the MAC.
	VectorInvalidMACValidPad
	// VectorInvalidMACInvalidPadBytes corrupts both the MAC and a non-final padding byte.
	VectorInvalidMACInvalidPadBytes
	// VectorInvalidMACInvalidPadLen corrupts the MAC and sets the final padding length byte to 0xff.
	VectorInvalidMACInvalidPadLen
)

type cbcSuiteSpec struct {
	id        uint16
	keyLen    int
	macLen    int
	blockSize int
	sha256MAC bool
	is3DES    bool
	tls12Only bool
}

// goCBCSuiteSpecs lists all CBC cipher suites supported by Go's crypto/tls client in preference order.
var goCBCSuiteSpecs = []cbcSuiteSpec{
	{id: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, keyLen: 16, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, keyLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, keyLen: 16, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, keyLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, keyLen: 32, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, keyLen: 32, macLen: 20, blockSize: 16},
	{id: tls.TLS_RSA_WITH_AES_128_CBC_SHA256, keyLen: 16, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: tls.TLS_RSA_WITH_AES_128_CBC_SHA, keyLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_RSA_WITH_AES_256_CBC_SHA, keyLen: 32, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, keyLen: 24, macLen: 20, blockSize: 8, is3DES: true},
	{id: tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, keyLen: 24, macLen: 20, blockSize: 8, is3DES: true},
}

var dheCBCSuiteSpecs = []cbcSuiteSpec{
	{id: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, keyLen: 16, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256, keyLen: 32, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, keyLen: 16, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA, keyLen: 32, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, keyLen: 24, macLen: 20, blockSize: 8, is3DES: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256, keyLen: 16, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256, keyLen: 32, macLen: 32, blockSize: 16, sha256MAC: true, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA, keyLen: 16, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA, keyLen: 32, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA, keyLen: 24, macLen: 20, blockSize: 8, is3DES: true},
}

func lookupCBCSuiteSpec(suite uint16) (cbcSuiteSpec, bool) {
	for _, spec := range goCBCSuiteSpecs {
		if spec.id == suite {
			return spec, true
		}
	}

	for _, spec := range dheCBCSuiteSpecs {
		if spec.id == suite {
			return spec, true
		}
	}

	return cbcSuiteSpec{}, false
}

// GoSupportedCBCSuitesForVersion returns CBC cipher suites supported by Go's crypto/tls for version.
func GoSupportedCBCSuitesForVersion(version uint16) []uint16 {
	if version < tls.VersionTLS10 || version > tls.VersionTLS12 {
		return nil
	}

	suites := make([]uint16, 0, len(goCBCSuiteSpecs))
	for _, spec := range goCBCSuiteSpecs {
		if spec.tls12Only && version < tls.VersionTLS12 {
			continue
		}

		suites = append(suites, spec.id)
	}

	return suites
}

func dheSupportedCBCSuitesForVersion(version uint16) []uint16 {
	if version < tls.VersionTLS10 || version > tls.VersionTLS12 {
		return nil
	}

	suites := make([]uint16, 0, len(dheCBCSuiteSpecs))
	for _, spec := range dheCBCSuiteSpecs {
		if spec.tls12Only && version < tls.VersionTLS12 {
			continue
		}

		suites = append(suites, spec.id)
	}

	return suites
}

func pHash(result, secret, seed []byte, h func() hash.Hash) {
	mac := hmac.New(h, secret)
	mac.Write(seed)
	a := mac.Sum(nil)

	var out []byte
	for len(result) > 0 {
		mac.Reset()
		mac.Write(a)
		mac.Write(seed)
		out = mac.Sum(out[:0])

		n := copy(result, out)
		result = result[n:]

		if len(result) == 0 {
			break
		}

		mac.Reset()
		mac.Write(a)
		a = mac.Sum(a[:0])
	}
}

func tlsPRF(version uint16, result, secret, label, seed []byte) error {
	labelAndSeed := make([]byte, len(label)+len(seed))
	copy(labelAndSeed, label)
	copy(labelAndSeed[len(label):], seed)

	switch version {
	case tls.VersionTLS12:
		pHash(result, secret, labelAndSeed, sha256.New)

		return nil
	case tls.VersionTLS10, tls.VersionTLS11:
		half := (len(secret) + 1) / 2
		s1 := secret[:half]
		s2 := secret[len(secret)-half:]

		//gosec:disable G401 -- MD5 is intentionally required for the TLS 1.0/1.1 PRF (RFC 4346 Section 5).
		pHash(result, s1, labelAndSeed, md5.New)

		shaOut := make([]byte, len(result))
		//gosec:disable G401 -- SHA-1 is intentionally required for the TLS 1.0/1.1 PRF (RFC 4346 Section 5).
		pHash(shaOut, s2, labelAndSeed, sha1.New)

		for i := range result {
			result[i] ^= shaOut[i]
		}

		return nil
	default:
		return fmt.Errorf("unsupported tls version for prf: 0x%04x", version)
	}
}

type cbcSession struct {
	version      uint16
	spec         cbcSuiteSpec
	clientMACKey []byte
	serverMACKey []byte
	clientBlock  cipher.Block
	serverBlock  cipher.Block
	clientIV     []byte
	serverIV     []byte
	clientSeq    uint64
	serverSeq    uint64
}

func newCBCSession(version, cipherSuite uint16, masterSecret, clientRandom, serverRandom []byte) (*cbcSession, error) {
	spec, ok := lookupCBCSuiteSpec(cipherSuite)
	if !ok {
		return nil, fmt.Errorf("unsupported cbc cipher suite: 0x%04x", cipherSuite)
	}

	if spec.tls12Only && version < tls.VersionTLS12 {
		return nil, fmt.Errorf("cipher suite 0x%04x requires TLS 1.2", cipherSuite)
	}

	if len(masterSecret) != 48 || len(clientRandom) != 32 || len(serverRandom) != 32 {
		return nil, errors.New("invalid tls key material length")
	}

	keyMaterialLen := 2*spec.macLen + 2*spec.keyLen + 2*spec.blockSize
	keyBlock := make([]byte, keyMaterialLen)

	// Per RFC 5246 Section 6.3, key expansion seed is server_random || client_random.
	seed := make([]byte, 0, len(serverRandom)+len(clientRandom))
	seed = append(seed, serverRandom...)
	seed = append(seed, clientRandom...)

	if err := tlsPRF(version, keyBlock, masterSecret, []byte("key expansion"), seed); err != nil {
		return nil, err
	}

	offset := 0
	clientMACKey := append([]byte(nil), keyBlock[offset:offset+spec.macLen]...)
	offset += spec.macLen
	serverMACKey := append([]byte(nil), keyBlock[offset:offset+spec.macLen]...)
	offset += spec.macLen
	clientWriteKey := keyBlock[offset : offset+spec.keyLen]
	offset += spec.keyLen
	serverWriteKey := keyBlock[offset : offset+spec.keyLen]
	offset += spec.keyLen
	clientIV := append([]byte(nil), keyBlock[offset:offset+spec.blockSize]...)
	offset += spec.blockSize
	serverIV := append([]byte(nil), keyBlock[offset:offset+spec.blockSize]...)

	clientBlock, err := newCBCBlockCipher(spec, clientWriteKey)
	if err != nil {
		return nil, err
	}

	serverBlock, err := newCBCBlockCipher(spec, serverWriteKey)
	if err != nil {
		return nil, err
	}

	return &cbcSession{
		version:      version,
		spec:         spec,
		clientMACKey: clientMACKey,
		serverMACKey: serverMACKey,
		clientBlock:  clientBlock,
		serverBlock:  serverBlock,
		clientIV:     clientIV,
		serverIV:     serverIV,
	}, nil
}

func newCBCBlockCipher(spec cbcSuiteSpec, key []byte) (cipher.Block, error) {
	if spec.is3DES {
		//gosec:disable G405 -- 3DES is intentionally required to probe legacy TLS 1.0-1.2 CBC cipher suites.
		return des.NewTripleDESCipher(key)
	}

	return aes.NewCipher(key)
}

func (s *cbcSession) syncPostHandshakeState(clientSeq, serverSeq uint64, clientLastBlock, serverLastBlock []byte) {
	s.clientSeq = clientSeq
	s.serverSeq = serverSeq

	if s.version == tls.VersionTLS10 {
		if len(clientLastBlock) >= s.spec.blockSize {
			copy(s.clientIV, clientLastBlock[len(clientLastBlock)-s.spec.blockSize:])
		}

		if len(serverLastBlock) >= s.spec.blockSize {
			copy(s.serverIV, serverLastBlock[len(serverLastBlock)-s.spec.blockSize:])
		}
	}
}

func (s *cbcSession) macHashFunc() func() hash.Hash {
	if s.spec.sha256MAC {
		return sha256.New
	}

	//gosec:disable G401 -- HMAC-SHA1 is intentionally required for TLS 1.0-1.2 CBC suites using SHA-1.
	return sha1.New
}

func (s *cbcSession) computeMAC(macKey []byte, seq uint64, recType uint8, version uint16, content []byte) ([]byte, error) {
	if len(content) > math.MaxUint16 {
		return nil, fmt.Errorf("tls record content too large: %d", len(content))
	}

	var header [13]byte
	binary.BigEndian.PutUint64(header[0:8], seq)
	header[8] = recType
	binary.BigEndian.PutUint16(header[9:11], version)
	//gosec:disable G115 -- len(content) is explicitly bounded by math.MaxUint16 above.
	binary.BigEndian.PutUint16(header[11:13], uint16(len(content)))

	h := hmac.New(s.macHashFunc(), macKey)
	h.Write(header[:])
	h.Write(content)

	return h.Sum(nil), nil
}

func (s *cbcSession) encryptRecord(recType uint8, content []byte, vector ProbeVector) ([]byte, error) {
	mac, err := s.computeMAC(s.clientMACKey, s.clientSeq, recType, s.version, content)
	if err != nil {
		return nil, err
	}

	switch vector {
	case VectorInvalidMACValidPad, VectorInvalidMACInvalidPadBytes, VectorInvalidMACInvalidPadLen:
		mac[len(mac)-1] ^= 0x01
	}

	blockSize := s.spec.blockSize
	rem := (len(content) + len(mac) + 1) % blockSize
	padLen := (blockSize - rem) % blockSize
	if padLen == 0 {
		// Ensure padLen >= 1 so there is always at least one non-final padding byte to mutate.
		padLen = blockSize
	}

	totalLen := len(content) + len(mac) + padLen + 1
	plaintext := make([]byte, totalLen)
	copy(plaintext, content)
	copy(plaintext[len(content):], mac)

	if padLen > math.MaxUint8 {
		return nil, fmt.Errorf("tls padding length too large: %d", padLen)
	}

	padStart := len(content) + len(mac)
	for i := padStart; i < totalLen; i++ {
		//gosec:disable G115 -- padLen is explicitly bounded by math.MaxUint8 above.
		plaintext[i] = byte(padLen)
	}

	switch vector {
	case VectorValidMACInvalidPadBytes, VectorInvalidMACInvalidPadBytes:
		plaintext[padStart] ^= 0x01
	case VectorInvalidMACInvalidPadLen:
		plaintext[totalLen-1] = 0xff
	}

	var payload []byte
	if s.version == tls.VersionTLS10 {
		ciphertext := make([]byte, totalLen)
		cipher.NewCBCEncrypter(s.clientBlock, s.clientIV).CryptBlocks(ciphertext, plaintext)
		copy(s.clientIV, ciphertext[totalLen-blockSize:])
		payload = ciphertext
	} else {
		explicitIV := make([]byte, blockSize)
		if _, err := rand.Read(explicitIV); err != nil {
			return nil, fmt.Errorf("generate explicit iv: %w", err)
		}

		ciphertext := make([]byte, totalLen)
		cipher.NewCBCEncrypter(s.clientBlock, explicitIV).CryptBlocks(ciphertext, plaintext)
		payload = make([]byte, blockSize+totalLen)
		copy(payload, explicitIV)
		copy(payload[blockSize:], ciphertext)
	}

	if len(payload) > math.MaxUint16 {
		return nil, fmt.Errorf("encrypted tls record too large: %d", len(payload))
	}

	s.clientSeq++

	record := make([]byte, 5+len(payload))
	record[0] = recType
	binary.BigEndian.PutUint16(record[1:3], s.version)
	//gosec:disable G115 -- len(payload) is explicitly bounded by math.MaxUint16 above.
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)

	return record, nil
}

func (s *cbcSession) decryptClientRecord(recType uint8, payload []byte) ([]byte, error) {
	return s.decryptRecord(true, recType, payload)
}

func (s *cbcSession) decryptServerRecord(recType uint8, payload []byte) ([]byte, error) {
	return s.decryptRecord(false, recType, payload)
}

func (s *cbcSession) decryptRecord(isClient bool, recType uint8, payload []byte) ([]byte, error) {
	block := s.serverBlock
	macKey := s.serverMACKey
	iv := s.serverIV
	seqPtr := &s.serverSeq

	if isClient {
		block = s.clientBlock
		macKey = s.clientMACKey
		iv = s.clientIV
		seqPtr = &s.clientSeq
	}

	blockSize := s.spec.blockSize
	var recordIV []byte
	var ct []byte

	if s.version == tls.VersionTLS10 {
		if len(payload) < blockSize || len(payload)%blockSize != 0 {
			return nil, errors.New("invalid tls 1.0 cbc ciphertext length")
		}

		recordIV = iv
		ct = payload
	} else {
		if len(payload) < 2*blockSize || len(payload)%blockSize != 0 {
			return nil, errors.New("invalid tls cbc ciphertext length")
		}

		recordIV = payload[:blockSize]
		ct = payload[blockSize:]
	}

	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, recordIV).CryptBlocks(pt, ct)

	if s.version == tls.VersionTLS10 {
		copy(iv, ct[len(ct)-blockSize:])
	}

	padLen := int(pt[len(pt)-1])
	padTotal := padLen + 1
	if padLen > math.MaxUint8 || padTotal+s.spec.macLen > len(pt) {
		return nil, errors.New("invalid cbc padding length")
	}

	padStart := len(pt) - padTotal
	//gosec:disable G115 -- padLen originates from a single byte and is bounded by math.MaxUint8.
	if !bytes.Equal(pt[padStart:], bytes.Repeat([]byte{byte(padLen)}, padTotal)) {
		return nil, errors.New("invalid cbc padding bytes")
	}

	contentEnd := padStart - s.spec.macLen
	content := pt[:contentEnd]
	gotMAC := pt[contentEnd:padStart]

	wantMAC, err := s.computeMAC(macKey, *seqPtr, recType, s.version, content)
	if err != nil {
		return nil, err
	}

	if !hmac.Equal(gotMAC, wantMAC) {
		return nil, errors.New("invalid tls record mac")
	}

	*seqPtr++

	return append([]byte(nil), content...), nil
}
