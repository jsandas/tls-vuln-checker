package dhetls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //gosec:disable G502 -- 3DES is intentionally required to probe legacy TLS 1.0-1.2 DHE CBC cipher suites.
	"crypto/hmac"
	"crypto/md5" //gosec:disable G501 -- MD5 is intentionally required for the TLS 1.0/1.1 PRF and transcript hash.
	"crypto/rand"
	"crypto/sha1" //gosec:disable G505 -- SHA-1 is intentionally required for TLS 1.0/1.1 PRF, transcript hash, and HMAC-SHA1 CBC suites.
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/jsandas/tls-simulator/ftls"
)

const maxCipherTailSize = 16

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
	// TLS 1.2 DHE AEAD suites
	{id: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	{id: ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, mode: modeChaCha20, keyLen: 32, ivLen: 12, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256, mode: modeGCM, keyLen: 16, ivLen: 4, tls12Only: true},
	{id: ftls.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384, mode: modeGCM, keyLen: 32, ivLen: 4, prfSHA384: true, tls12Only: true},
	// TLS 1.0-1.2 DHE CBC suites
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

// AllCipherSuites returns all supported TLS 1.0-1.2 DHE cipher suite IDs.
func AllCipherSuites() []uint16 {
	ids := make([]uint16, 0, len(supportedSuiteSpecs))
	for _, spec := range supportedSuiteSpecs {
		ids = append(ids, spec.id)
	}

	return ids
}

// CipherSuitesForVersion returns supported DHE cipher suites valid for version.
func CipherSuitesForVersion(version uint16) []uint16 {
	if version < tls.VersionTLS10 || version > tls.VersionTLS12 {
		return nil
	}

	ids := make([]uint16, 0, len(supportedSuiteSpecs))
	for _, spec := range supportedSuiteSpecs {
		if spec.tls12Only && version < tls.VersionTLS12 {
			continue
		}
		ids = append(ids, spec.id)
	}

	return ids
}

// CBCCipherSuitesForVersion returns supported DHE CBC cipher suites valid for version.
func CBCCipherSuitesForVersion(version uint16) []uint16 {
	if version < tls.VersionTLS10 || version > tls.VersionTLS12 {
		return nil
	}

	var ids []uint16
	for _, spec := range supportedSuiteSpecs {
		if spec.mode != modeCBC {
			continue
		}
		if spec.tls12Only && version < tls.VersionTLS12 {
			continue
		}
		ids = append(ids, spec.id)
	}

	return ids
}

// IsSupportedSuite reports whether id is supported by dhetls.
func IsSupportedSuite(id uint16) bool {
	_, ok := lookupSuiteSpec(id)

	return ok
}

// UsesSHA384PRF reports whether suite ID uses SHA-384 for the TLS 1.2 PRF and transcript hash.
func UsesSHA384PRF(id uint16) bool {
	spec, ok := lookupSuiteSpec(id)

	return ok && spec.prfSHA384
}

func lookupSuiteSpec(id uint16) (suiteSpec, bool) {
	for _, spec := range supportedSuiteSpecs {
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

// TLSPRF computes the TLS 1.0, 1.1, or 1.2 pseudorandom function into result.
func TLSPRF(version uint16, prfSHA384 bool, result, secret, label, seed []byte) error {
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

// TranscriptHash returns the handshake transcript digest for version and PRF selection.
func TranscriptHash(version uint16, prfSHA384 bool, transcript []byte) ([]byte, error) {
	switch version {
	case tls.VersionTLS12:
		if prfSHA384 {
			sum := sha512.Sum384(transcript)

			return sum[:], nil
		}
		sum := sha256.Sum256(transcript)

		return sum[:], nil
	case tls.VersionTLS10, tls.VersionTLS11:
		//gosec:disable G401 -- MD5 is intentionally required for the TLS 1.0/1.1 handshake transcript hash.
		md5Sum := md5.Sum(transcript)
		//gosec:disable G401 -- SHA-1 is intentionally required for the TLS 1.0/1.1 handshake transcript hash.
		sha1Sum := sha1.Sum(transcript)
		out := make([]byte, 0, len(md5Sum)+len(sha1Sum))
		out = append(out, md5Sum[:]...)
		out = append(out, sha1Sum[:]...)

		return out, nil
	default:
		return nil, fmt.Errorf("unsupported tls version for transcript hash: 0x%04x", version)
	}
}

// RecordSession holds symmetric TLS 1.0-1.2 record-layer state for a negotiated DHE suite.
type RecordSession struct {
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

	clientLastCipherTail []byte
	serverLastCipherTail []byte
}

// NewRecordSession derives TLS 1.0-1.2 record keys from masterSecret and randoms.
func NewRecordSession(version, suiteID uint16, masterSecret, clientRandom, serverRandom []byte) (*RecordSession, error) {
	spec, ok := lookupSuiteSpec(suiteID)
	if !ok {
		return nil, fmt.Errorf("unsupported dhe cipher suite: 0x%04x", suiteID)
	}
	if spec.tls12Only && version < tls.VersionTLS12 {
		return nil, fmt.Errorf("cipher suite 0x%04x requires TLS 1.2", suiteID)
	}
	if len(masterSecret) != 48 || len(clientRandom) != 32 || len(serverRandom) != 32 {
		return nil, errors.New("invalid tls key material length")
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
	if err := TLSPRF(version, spec.prfSHA384, keyBlock, masterSecret, []byte("key expansion"), seed); err != nil {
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

	return &RecordSession{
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

// EncryptClientRecord encrypts and frames a TLS record using the client write state.
func (s *RecordSession) EncryptClientRecord(recType uint8, plaintext []byte) ([]byte, error) {
	return s.encryptRecord(true, recType, plaintext)
}

// EncryptServerRecord encrypts and frames a TLS record using the server write state.
func (s *RecordSession) EncryptServerRecord(recType uint8, plaintext []byte) ([]byte, error) {
	return s.encryptRecord(false, recType, plaintext)
}

// DecryptClientRecord decrypts a TLS record using the client write state.
func (s *RecordSession) DecryptClientRecord(recType uint8, body []byte) ([]byte, error) {
	return s.decryptRecord(true, recType, body)
}

// DecryptServerRecord decrypts a TLS record using the server write state.
func (s *RecordSession) DecryptServerRecord(recType uint8, body []byte) ([]byte, error) {
	return s.decryptRecord(false, recType, body)
}

func (s *RecordSession) encryptRecord(isClient bool, recType uint8, plaintext []byte) ([]byte, error) {
	seqPtr := &s.serverSeq
	key := s.serverKey
	macKey := s.serverMACKey
	iv := s.serverIV
	tailPtr := &s.serverLastCipherTail
	if isClient {
		seqPtr = &s.clientSeq
		key = s.clientKey
		macKey = s.clientMACKey
		iv = s.clientIV
		tailPtr = &s.clientLastCipherTail
	}

	var (
		body []byte
		err  error
	)

	switch s.spec.mode {
	case modeGCM:
		body, err = s.encryptGCM(*seqPtr, recType, plaintext, key, iv)
	case modeChaCha20:
		body, err = s.encryptChaCha20(*seqPtr, recType, plaintext, key, iv)
	case modeCBC:
		body, err = s.encryptCBC(*seqPtr, recType, plaintext, key, macKey, iv)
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
	//gosec:disable G115 -- checked against math.MaxUint16 above.
	binary.BigEndian.PutUint16(record[3:5], uint16(len(body)))
	copy(record[5:], body)

	*seqPtr++
	*tailPtr = copyTail(*tailPtr, body)

	return record, nil
}

func (s *RecordSession) decryptRecord(isClient bool, recType uint8, body []byte) ([]byte, error) {
	seqPtr := &s.serverSeq
	key := s.serverKey
	macKey := s.serverMACKey
	iv := s.serverIV
	tailPtr := &s.serverLastCipherTail
	if isClient {
		seqPtr = &s.clientSeq
		key = s.clientKey
		macKey = s.clientMACKey
		iv = s.clientIV
		tailPtr = &s.clientLastCipherTail
	}

	var (
		pt  []byte
		err error
	)

	switch s.spec.mode {
	case modeGCM:
		pt, err = s.decryptGCM(*seqPtr, recType, body, key, iv)
	case modeChaCha20:
		pt, err = s.decryptChaCha20(*seqPtr, recType, body, key, iv)
	case modeCBC:
		pt, err = s.decryptCBC(*seqPtr, recType, body, key, macKey, iv)
	default:
		return nil, fmt.Errorf("unknown cipher mode %d", s.spec.mode)
	}
	if err != nil {
		return nil, err
	}

	*seqPtr++
	*tailPtr = copyTail(*tailPtr, body)

	return pt, nil
}

func (s *RecordSession) newBlockCipher(key []byte) (cipher.Block, error) {
	if s.spec.is3DES {
		//gosec:disable G405 -- 3DES is intentionally required to probe legacy TLS 1.0-1.2 DHE CBC suites.
		return des.NewTripleDESCipher(key)
	}

	return aes.NewCipher(key)
}

func (s *RecordSession) computeMAC(macKey []byte, seq uint64, recType uint8, content []byte) ([]byte, error) {
	if len(content) > math.MaxUint16 {
		return nil, fmt.Errorf("tls record content too large: %d", len(content))
	}

	var header [13]byte
	binary.BigEndian.PutUint64(header[0:8], seq)
	header[8] = recType
	binary.BigEndian.PutUint16(header[9:11], s.version)
	//gosec:disable G115 -- checked against math.MaxUint16 above.
	binary.BigEndian.PutUint16(header[11:13], uint16(len(content)))

	var h func() hash.Hash
	if s.spec.macSHA256 {
		h = sha256.New
	} else {
		//gosec:disable G401 -- SHA-1 is intentionally required for HMAC-SHA1 CBC suites.
		h = sha1.New
	}

	mac := hmac.New(h, macKey)
	mac.Write(header[:])
	mac.Write(content)

	return mac.Sum(nil), nil
}

func (s *RecordSession) encryptGCM(seq uint64, recType uint8, plaintext, key, implicitIV []byte) ([]byte, error) {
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
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	aad := buildAEADAAD(seq, recType, s.version, len(plaintext))
	//gosec:disable G407 -- nonce is populated from the derived implicit IV and monotonic TLS record sequence number.
	sealed := aead.Seal(nil, nonce, plaintext, aad)

	body := make([]byte, 8+len(sealed))
	copy(body[:8], nonce[4:12])
	copy(body[8:], sealed)

	return body, nil
}

func (s *RecordSession) decryptGCM(seq uint64, recType uint8, body, key, implicitIV []byte) ([]byte, error) {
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
	aad := buildAEADAAD(seq, recType, s.version, len(ciphertext)-aead.Overhead())

	return aead.Open(nil, nonce, ciphertext, aad)
}

func (s *RecordSession) encryptChaCha20(seq uint64, recType uint8, plaintext, key, implicitIV []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	nonce := xorChaChaNonce(implicitIV, seq)
	aad := buildAEADAAD(seq, recType, s.version, len(plaintext))

	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func (s *RecordSession) decryptChaCha20(seq uint64, recType uint8, body, key, implicitIV []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	if len(body) < aead.Overhead() {
		return nil, errors.New("chacha20 record too short")
	}

	nonce := xorChaChaNonce(implicitIV, seq)
	aad := buildAEADAAD(seq, recType, s.version, len(body)-aead.Overhead())

	return aead.Open(nil, nonce, body, aad)
}

func (s *RecordSession) encryptCBC(seq uint64, recType uint8, plaintext, key, macKey, iv []byte) ([]byte, error) {
	block, err := s.newBlockCipher(key)
	if err != nil {
		return nil, err
	}

	mac, err := s.computeMAC(macKey, seq, recType, plaintext)
	if err != nil {
		return nil, err
	}

	bs := s.spec.blockSize
	rawLen := len(plaintext) + len(mac)
	padLen := bs - (rawLen % bs)
	if padLen == 0 {
		padLen = bs
	}

	padded := make([]byte, rawLen+padLen)
	copy(padded, plaintext)
	copy(padded[len(plaintext):], mac)
	padByte := byte((padLen - 1) & 0xff)
	for i := rawLen; i < len(padded); i++ {
		padded[i] = padByte
	}

	if s.version == tls.VersionTLS10 {
		ciphertext := make([]byte, len(padded))
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
		copy(iv, ciphertext[len(ciphertext)-bs:])

		return ciphertext, nil
	}

	explicitIV := make([]byte, bs)
	if _, err = rand.Read(explicitIV); err != nil {
		return nil, err
	}

	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, explicitIV).CryptBlocks(ciphertext, padded)
	body := make([]byte, bs+len(ciphertext))
	copy(body[:bs], explicitIV)
	copy(body[bs:], ciphertext)

	return body, nil
}

func (s *RecordSession) decryptCBC(seq uint64, recType uint8, body, key, macKey, iv []byte) ([]byte, error) {
	block, err := s.newBlockCipher(key)
	if err != nil {
		return nil, err
	}

	bs := s.spec.blockSize
	var (
		recordIV   []byte
		ciphertext []byte
	)

	if s.version == tls.VersionTLS10 {
		if len(body) < bs || len(body)%bs != 0 {
			return nil, errors.New("invalid tls 1.0 cbc ciphertext length")
		}
		recordIV = iv
		ciphertext = body
	} else {
		if len(body) < 2*bs || len(body)%bs != 0 {
			return nil, errors.New("invalid tls cbc ciphertext length")
		}
		recordIV = body[:bs]
		ciphertext = body[bs:]
	}

	pt := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, recordIV).CryptBlocks(pt, ciphertext)

	if s.version == tls.VersionTLS10 {
		copy(iv, ciphertext[len(ciphertext)-bs:])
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

	wantMAC, err := s.computeMAC(macKey, seq, recType, content)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(gotMAC, wantMAC) {
		return nil, errors.New("invalid tls record mac")
	}

	return append([]byte(nil), content...), nil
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

func copyTail(dst, recBody []byte) []byte {
	if len(recBody) == 0 {
		return dst
	}

	start := 0
	if len(recBody) > maxCipherTailSize {
		start = len(recBody) - maxCipherTailSize
	}

	return append(dst[:0], recBody[start:]...)
}
