package clientreneg

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //gosec:disable G502 -- 3DES is intentionally required to probe legacy TLS 1.0-1.2 renegotiation.
	"crypto/hmac"
	"crypto/md5" //gosec:disable G501 -- MD5 is intentionally required for the TLS 1.0/1.1 PRF (RFC 4346 Section 5).
	"crypto/rand"
	"crypto/sha1" //gosec:disable G505 -- SHA-1 is intentionally required for TLS 1.0/1.1 PRF and HMAC-SHA1 CBC suites.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"net"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/jsandas/tls-simulator/ftls"
)

const (
	tlsRecordTypeChangeCipherSpec uint8 = 0x14
	tlsRecordTypeAlert            uint8 = 0x15
	tlsRecordTypeHandshake        uint8 = 0x16

	maxCipherTailSize = 16
)

type cipherMode uint8

const (
	modeCBC cipherMode = iota
	modeGCM
	modeChaCha20
)

type suiteSpec struct {
	id        uint16
	mode      cipherMode
	keyLen    int
	ivLen     int
	macLen    int
	blockSize int
	prfSHA384 bool
	macSHA256 bool
	is3DES    bool
	tls12Only bool
}

var supportedSuiteSpecs = []suiteSpec{
	// TLS 1.2 AEAD suites
	{id: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	{id: tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, mode: modeChaCha20, keyLen: 32, ivLen: 12, tls12Only: true},
	{id: tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, mode: modeChaCha20, keyLen: 32, ivLen: 12, tls12Only: true},
	{id: tls.TLS_RSA_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: tls.TLS_RSA_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	// CBC suites (TLS 1.0 - 1.2)
	{id: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: tls.TLS_RSA_WITH_AES_128_CBC_SHA256, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_RSA_WITH_AES_128_CBC_SHA, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_RSA_WITH_AES_256_CBC_SHA, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 20, blockSize: 16},
	{id: tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, mode: modeCBC, keyLen: 24, ivLen: 8, macLen: 20, blockSize: 8, is3DES: true},
	{id: tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, mode: modeCBC, keyLen: 24, ivLen: 8, macLen: 20, blockSize: 8, is3DES: true},
}

var dheSuiteSpecs = []suiteSpec{
	// TLS 1.2 DHE AEAD suites
	{id: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, mode: modeChaCha20, keyLen: 32, ivLen: 12, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	// TLS 1.0 - 1.2 DHE CBC suites
	{id: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, mode: modeCBC, keyLen: 24, ivLen: 8, macLen: 20, blockSize: 8, is3DES: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 32, blockSize: 16, macSHA256: true, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA, mode: modeCBC, keyLen: 16, ivLen: 16, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA, mode: modeCBC, keyLen: 32, ivLen: 16, macLen: 20, blockSize: 16},
	{id: ftls.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA, mode: modeCBC, keyLen: 24, ivLen: 8, macLen: 20, blockSize: 8, is3DES: true},
}

func supportedCipherSuiteIDs() []uint16 {
	ids := make([]uint16, 0, len(supportedSuiteSpecs))
	for _, spec := range supportedSuiteSpecs {
		ids = append(ids, spec.id)
	}

	return ids
}

func dheCipherSuiteIDs() []uint16 {
	ids := make([]uint16, 0, len(dheSuiteSpecs))
	for _, spec := range dheSuiteSpecs {
		ids = append(ids, spec.id)
	}

	return ids
}

func lookupSuiteSpec(id uint16) (suiteSpec, bool) {
	for _, spec := range supportedSuiteSpecs {
		if spec.id == id {
			return spec, true
		}
	}

	for _, spec := range dheSuiteSpecs {
		if spec.id == id {
			return spec, true
		}
	}

	return suiteSpec{}, false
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

func tlsPRF(version uint16, prfSHA384 bool, result, secret, label, seed []byte) error {
	labelAndSeed := make([]byte, len(label)+len(seed))
	copy(labelAndSeed, label)
	copy(labelAndSeed[len(label):], seed)

	switch version {
	case tls.VersionTLS12:
		if prfSHA384 {
			pHash(result, secret, labelAndSeed, sha512.New384)
		} else {
			pHash(result, secret, labelAndSeed, sha256.New)
		}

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

type recordSession struct {
	version uint16
	spec    suiteSpec

	clientMACKey []byte
	serverMACKey []byte
	clientKey    []byte
	serverKey    []byte
	clientIV     []byte
	serverIV     []byte

	clientSeq uint64
	serverSeq uint64

	clientPrevBlock []byte
	serverPrevBlock []byte
}

func newRecordSession(version, suiteID uint16, masterSecret, clientRandom, serverRandom []byte) (*recordSession, error) {
	spec, ok := lookupSuiteSpec(suiteID)
	if !ok {
		return nil, fmt.Errorf("unsupported cipher suite 0x%04x for renegotiation probe", suiteID)
	}

	if len(masterSecret) != 48 || len(clientRandom) != 32 || len(serverRandom) != 32 {
		return nil, errors.New("invalid TLS key derivation inputs")
	}

	seed := make([]byte, 64)
	copy(seed[:32], serverRandom)
	copy(seed[32:], clientRandom)

	ivLen := spec.ivLen
	if spec.mode == modeCBC && version >= tls.VersionTLS11 {
		ivLen = 0
	}

	totalLen := 2*spec.macLen + 2*spec.keyLen + 2*ivLen
	keyBlock := make([]byte, totalLen)
	if err := tlsPRF(version, spec.prfSHA384, keyBlock, masterSecret, []byte("key expansion"), seed); err != nil {
		return nil, err
	}

	off := 0
	clientMACKey := append([]byte(nil), keyBlock[off:off+spec.macLen]...)
	off += spec.macLen
	serverMACKey := append([]byte(nil), keyBlock[off:off+spec.macLen]...)
	off += spec.macLen
	clientKey := append([]byte(nil), keyBlock[off:off+spec.keyLen]...)
	off += spec.keyLen
	serverKey := append([]byte(nil), keyBlock[off:off+spec.keyLen]...)
	off += spec.keyLen
	clientIV := append([]byte(nil), keyBlock[off:off+ivLen]...)
	off += ivLen
	serverIV := append([]byte(nil), keyBlock[off:off+ivLen]...)

	return &recordSession{
		version:      version,
		spec:         spec,
		clientMACKey: clientMACKey,
		serverMACKey: serverMACKey,
		clientKey:    clientKey,
		serverKey:    serverKey,
		clientIV:     clientIV,
		serverIV:     serverIV,
	}, nil
}

func (s *recordSession) syncState(clientSeq, serverSeq uint64, clientTail, serverTail []byte) {
	s.clientSeq = clientSeq
	s.serverSeq = serverSeq
	if s.spec.mode == modeCBC && s.version == tls.VersionTLS10 {
		if len(clientTail) >= s.spec.blockSize {
			s.clientPrevBlock = append([]byte(nil), clientTail[len(clientTail)-s.spec.blockSize:]...)
		}
		if len(serverTail) >= s.spec.blockSize {
			s.serverPrevBlock = append([]byte(nil), serverTail[len(serverTail)-s.spec.blockSize:]...)
		}
	}
}

func (s *recordSession) newBlockCipher(key []byte) (cipher.Block, error) {
	if s.spec.is3DES {
		//gosec:disable G405 -- 3DES is intentionally required for legacy TLS renegotiation probing.
		return des.NewTripleDESCipher(key)
	}

	return aes.NewCipher(key)
}

func (s *recordSession) computeMAC(seq uint64, recType uint8, payload, key []byte) []byte {
	var header [13]byte
	binary.BigEndian.PutUint64(header[0:8], seq)
	header[8] = recType
	binary.BigEndian.PutUint16(header[9:11], s.version)
	binary.BigEndian.PutUint16(header[11:13], uint16(len(payload))) // #nosec G115 -- TLS record payload <= 16384 bytes.

	var h func() hash.Hash
	if s.spec.macSHA256 {
		h = sha256.New
	} else {
		//gosec:disable G401 -- SHA-1 is intentionally required for HMAC-SHA1 CBC suites.
		h = sha1.New
	}

	mac := hmac.New(h, key)
	mac.Write(header[:])
	mac.Write(payload)

	return mac.Sum(nil)
}

func (s *recordSession) encryptRecord(recType uint8, plaintext []byte) ([]byte, error) {
	seq := s.clientSeq
	var (
		body []byte
		err  error
	)

	switch s.spec.mode {
	case modeGCM:
		body, err = s.encryptGCM(seq, recType, plaintext)
	case modeChaCha20:
		body, err = s.encryptChaCha20(seq, recType, plaintext)
	case modeCBC:
		body, err = s.encryptCBC(seq, recType, plaintext)
	default:
		return nil, fmt.Errorf("unknown cipher mode %d", s.spec.mode)
	}

	if err != nil {
		return nil, err
	}

	if len(body) > math.MaxUint16 {
		return nil, fmt.Errorf("encrypted record too large: %d bytes", len(body))
	}

	record := make([]byte, 5+len(body))
	record[0] = recType
	binary.BigEndian.PutUint16(record[1:3], s.version)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(body))) // #nosec G115 -- checked against math.MaxUint16.
	copy(record[5:], body)

	s.clientSeq++

	return record, nil
}

func (s *recordSession) decryptClientRecordAtSeq(seq uint64, recType uint8, body []byte) ([]byte, error) {
	switch s.spec.mode {
	case modeGCM:
		return s.decryptGCM(seq, recType, body, s.clientKey, s.clientIV)
	case modeChaCha20:
		return s.decryptChaCha20(seq, recType, body, s.clientKey, s.clientIV)
	case modeCBC:
		pt, _, err := s.decryptCBC(body, s.clientKey, s.clientIV)

		return pt, err
	default:
		return nil, fmt.Errorf("unknown cipher mode %d", s.spec.mode)
	}
}

func (s *recordSession) decryptServerRecord(recType uint8, body []byte) ([]byte, error) {
	seq := s.serverSeq
	var (
		pt      []byte
		newTail []byte
		err     error
	)

	switch s.spec.mode {
	case modeGCM:
		pt, err = s.decryptGCM(seq, recType, body, s.serverKey, s.serverIV)
	case modeChaCha20:
		pt, err = s.decryptChaCha20(seq, recType, body, s.serverKey, s.serverIV)
	case modeCBC:
		iv := s.serverPrevBlock
		if len(iv) == 0 {
			iv = s.serverIV
		}
		pt, newTail, err = s.decryptCBC(body, s.serverKey, iv)
	default:
		return nil, fmt.Errorf("unknown cipher mode %d", s.spec.mode)
	}

	if err != nil {
		return nil, err
	}

	s.serverSeq++
	if s.spec.mode == modeCBC && s.version == tls.VersionTLS10 && len(newTail) > 0 {
		s.serverPrevBlock = newTail
	}

	return pt, nil
}

func (s *recordSession) encryptGCM(seq uint64, recType uint8, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(s.clientKey)
	if err != nil {
		return nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	copy(nonce[:4], s.clientIV)
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	aad := buildAEADAAD(seq, recType, s.version, len(plaintext))
	//gosec:disable G407 -- nonce is populated from the derived implicit IV and monotonic TLS record sequence number.
	sealed := aead.Seal(nil, nonce, plaintext, aad)

	body := make([]byte, 8+len(sealed))
	copy(body[:8], nonce[4:12])
	copy(body[8:], sealed)

	return body, nil
}

func (s *recordSession) decryptGCM(seq uint64, recType uint8, body, key, implicitIV []byte) ([]byte, error) {
	if len(body) < 8+16 {
		return nil, errors.New("gcm record too short")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, 12)
	copy(nonce[:4], implicitIV)
	copy(nonce[4:12], body[:8])

	ciphertext := body[8:]
	ptLen := len(ciphertext) - aead.Overhead()
	aad := buildAEADAAD(seq, recType, s.version, ptLen)

	return aead.Open(nil, nonce, ciphertext, aad)
}

func (s *recordSession) encryptChaCha20(seq uint64, recType uint8, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(s.clientKey)
	if err != nil {
		return nil, err
	}

	nonce := xorChaChaNonce(s.clientIV, seq)
	aad := buildAEADAAD(seq, recType, s.version, len(plaintext))

	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func (s *recordSession) decryptChaCha20(seq uint64, recType uint8, body, key, iv []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	if len(body) < aead.Overhead() {
		return nil, errors.New("chacha20 record too short")
	}

	nonce := xorChaChaNonce(iv, seq)
	aad := buildAEADAAD(seq, recType, s.version, len(body)-aead.Overhead())

	return aead.Open(nil, nonce, body, aad)
}

func (s *recordSession) encryptCBC(seq uint64, recType uint8, plaintext []byte) ([]byte, error) {
	block, err := s.newBlockCipher(s.clientKey)
	if err != nil {
		return nil, err
	}

	mac := s.computeMAC(seq, recType, plaintext, s.clientMACKey)
	raw := make([]byte, len(plaintext)+len(mac))
	copy(raw, plaintext)
	copy(raw[len(plaintext):], mac)

	bs := s.spec.blockSize
	padLen := bs - (len(raw) % bs)
	if padLen == 0 {
		padLen = bs
	}

	padded := make([]byte, len(raw)+padLen)
	copy(padded, raw)
	padByte := byte((padLen - 1) & 0xff)
	for i := len(raw); i < len(padded); i++ {
		padded[i] = padByte
	}

	var (
		iv         []byte
		explicitIV bool
	)

	if s.version >= tls.VersionTLS11 {
		iv = make([]byte, bs)
		if _, err = rand.Read(iv); err != nil {
			return nil, err
		}
		explicitIV = true
	} else {
		if len(s.clientPrevBlock) == bs {
			iv = s.clientPrevBlock
		} else {
			iv = s.clientIV
		}
	}

	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	s.clientPrevBlock = append([]byte(nil), ciphertext[len(ciphertext)-bs:]...)

	if explicitIV {
		body := make([]byte, bs+len(ciphertext))
		copy(body[:bs], iv)
		copy(body[bs:], ciphertext)

		return body, nil
	}

	return ciphertext, nil
}

func (s *recordSession) decryptCBC(body, key, implicitIV []byte) ([]byte, []byte, error) {
	block, err := s.newBlockCipher(key)
	if err != nil {
		return nil, nil, err
	}

	bs := s.spec.blockSize
	var (
		iv         []byte
		ciphertext []byte
	)

	if s.version >= tls.VersionTLS11 {
		if len(body) < 2*bs || len(body)%bs != 0 {
			return nil, nil, errors.New("invalid explicit-iv cbc record length")
		}
		iv = body[:bs]
		ciphertext = body[bs:]
	} else {
		if len(body) < bs || len(body)%bs != 0 || len(implicitIV) != bs {
			return nil, nil, errors.New("invalid implicit-iv cbc record length")
		}
		iv = implicitIV
		ciphertext = body
	}

	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)

	padLen := int(plaintext[len(plaintext)-1]) + 1
	if padLen > len(plaintext) || padLen+s.spec.macLen > len(plaintext) {
		return nil, nil, errors.New("invalid cbc padding length")
	}

	contentLen := len(plaintext) - padLen - s.spec.macLen
	newTail := append([]byte(nil), ciphertext[len(ciphertext)-bs:]...)

	return plaintext[:contentLen], newTail, nil
}

func buildAEADAAD(seq uint64, recType uint8, version uint16, length int) []byte {
	var aad [13]byte
	binary.BigEndian.PutUint64(aad[0:8], seq)
	aad[8] = recType
	binary.BigEndian.PutUint16(aad[9:11], version)
	binary.BigEndian.PutUint16(aad[11:13], uint16(length)) // #nosec G115 -- TLS record length <= 16384.

	return aad[:]
}

func xorChaChaNonce(implicitIV []byte, seq uint64) []byte {
	nonce := append([]byte(nil), implicitIV...)
	var seqBytes [12]byte
	binary.BigEndian.PutUint64(seqBytes[4:12], seq)
	for i := range nonce {
		nonce[i] ^= seqBytes[i]
	}

	return nonce
}

// renegTapConn wraps a net.Conn to capture ServerHello fields, the client's
// encrypted Finished record (at seq 0), and post-CCS sequence numbers/IV tails.
type renegTapConn struct {
	net.Conn

	gotServerHello             bool
	serverRandom               []byte
	serverSecureRenegotiation  bool
	serverExtendedMasterSecret bool
	serverEncrypted            bool
	serverSeq                  uint64
	serverLastCipherTail       []byte
	serverRecordBuf            []byte
	serverHandshakeBuf         []byte

	clientEncrypted      bool
	clientSeq            uint64
	clientFinishedBody   []byte
	clientLastCipherTail []byte
	clientRecordBuf      []byte
}

func (c *renegTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observeServerBytes(p[:n])
	}

	return n, err
}

func (c *renegTapConn) Write(p []byte) (int, error) {
	c.observeClientBytes(p)

	return c.Conn.Write(p)
}

func (c *renegTapConn) observeServerBytes(data []byte) {
	c.serverRecordBuf = append(c.serverRecordBuf, data...)
	for len(c.serverRecordBuf) >= 5 {
		recType := c.serverRecordBuf[0]
		length := int(binary.BigEndian.Uint16(c.serverRecordBuf[3:5]))
		recTotal := 5 + length
		if len(c.serverRecordBuf) < recTotal {
			break
		}

		body := c.serverRecordBuf[5:recTotal]
		c.serverRecordBuf = c.serverRecordBuf[recTotal:]

		if !c.serverEncrypted {
			switch recType {
			case tlsRecordTypeHandshake:
				c.serverHandshakeBuf = append(c.serverHandshakeBuf, body...)
				c.parseServerHandshakeMessages()
			case tlsRecordTypeChangeCipherSpec:
				c.serverEncrypted = true
			}
		} else {
			c.serverSeq++
			c.serverLastCipherTail = copyCipherTail(c.serverLastCipherTail, body)
		}
	}
}

func (c *renegTapConn) observeClientBytes(data []byte) {
	c.clientRecordBuf = append(c.clientRecordBuf, data...)
	for len(c.clientRecordBuf) >= 5 {
		recType := c.clientRecordBuf[0]
		length := int(binary.BigEndian.Uint16(c.clientRecordBuf[3:5]))
		recTotal := 5 + length
		if len(c.clientRecordBuf) < recTotal {
			break
		}

		body := c.clientRecordBuf[5:recTotal]
		c.clientRecordBuf = c.clientRecordBuf[recTotal:]

		if !c.clientEncrypted {
			if recType == tlsRecordTypeChangeCipherSpec {
				c.clientEncrypted = true
			}
		} else {
			if c.clientSeq == 0 && recType == tlsRecordTypeHandshake {
				c.clientFinishedBody = append([]byte(nil), body...)
			}
			c.clientSeq++
			c.clientLastCipherTail = copyCipherTail(c.clientLastCipherTail, body)
		}
	}
}

func (c *renegTapConn) parseServerHandshakeMessages() {
	for len(c.serverHandshakeBuf) >= 4 {
		msgType := c.serverHandshakeBuf[0]
		msgLen := int(c.serverHandshakeBuf[1])<<16 | int(c.serverHandshakeBuf[2])<<8 | int(c.serverHandshakeBuf[3])
		msgTotal := 4 + msgLen
		if len(c.serverHandshakeBuf) < msgTotal {
			break
		}

		msg := c.serverHandshakeBuf[:msgTotal]
		c.serverHandshakeBuf = c.serverHandshakeBuf[msgTotal:]

		if msgType == ftls.TypeServerHello && !c.gotServerHello {
			sh := &ftls.ServerHelloMsg{}
			if sh.Unmarshal(msg) {
				c.gotServerHello = true
				c.serverRandom = append([]byte(nil), sh.Random...)
				c.serverSecureRenegotiation = sh.SecureRenegotiationSupported
				c.serverExtendedMasterSecret = sh.ExtendedMasterSecret
			}
		}
	}
}

func copyCipherTail(dst, recBody []byte) []byte {
	if len(recBody) == 0 {
		return dst
	}

	start := 0
	if len(recBody) > maxCipherTailSize {
		start = len(recBody) - maxCipherTailSize
	}

	return append(dst[:0], recBody[start:]...)
}
