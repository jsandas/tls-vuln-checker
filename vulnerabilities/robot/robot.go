package robot

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	handshakeTypeServerHello    uint8 = 0x02
	handshakeTypeCertificate    uint8 = 0x0B
	handshakeTypeServerDone     uint8 = 0x0E
	handshakeTypeClientKeyExchg uint8 = 0x10
)

const (
	defaultCheckTimeout = 20 * time.Second
	defaultReadTimeout  = 1500 * time.Millisecond
)

var errRSANotSupported = errors.New("static RSA key exchange not supported")

type probeVector int

const (
	vectorValid probeVector = iota
	vectorWrongVersion
	vectorMissingZero
	vectorWrongPMSLen
	vectorZeroInPrefix
	vectorBadBlockType
)

var allMalformedVectors = []probeVector{
	vectorWrongVersion,
	vectorMissingZero,
	vectorWrongPMSLen,
	vectorZeroInPrefix,
	vectorBadBlockType,
}

var staticRSACipherSuites = []uint16{
	ftls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA256,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

var _ result.ProfileChecker = (*ROBOT)(nil)

// ROBOT checks for Bleichenbacher RSA PKCS#1 v1.5 oracle differences (CVE-2017-13099).
type ROBOT struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`

	probeVector func(ctx context.Context, host, port string, vector probeVector) (string, error)
}

// Status returns the result status string for the check.
func (r *ROBOT) Status() string {
	return r.Vulnerable
}

func (r *ROBOT) reset() {
	r.Vulnerable = ""
}

func (r *ROBOT) checkTimeout() time.Duration {
	if r != nil && r.Timeout > 0 {
		return r.Timeout
	}

	return defaultCheckTimeout
}

func (r *ROBOT) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if r != nil && r.DialContext != nil {
		return r.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (r *ROBOT) startTLSFunc() func(context.Context, net.Conn, string) error {
	if r != nil && r.StartTLS != nil {
		return r.StartTLS
	}

	return starttls.StartTLS
}

func (r *ROBOT) probeVectorFn() func(context.Context, string, string, probeVector) (string, error) {
	if r != nil && r.probeVector != nil {
		return r.probeVector
	}

	return r.probeVectorSignature
}

// Check executes the ROBOT probe set and compares server responses across
// valid and malformed PKCS#1 v1.5 RSA ClientKeyExchange vectors.
func (r *ROBOT) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), r.checkTimeout())
	defer cancel()

	return r.CheckContext(ctx, host, port)
}

// CheckContext executes the ROBOT check using ctx for cancellation and deadlines.
func (r *ROBOT) CheckContext(ctx context.Context, host, port string) error {
	r.reset()

	if host == "" || port == "" {
		r.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		r.Vulnerable = result.Error

		return err
	}

	if r.ProfileBuilder != nil {
		profile, err := r.ProfileBuilder(ctx, host, port)
		if err != nil {
			r.Vulnerable = result.Error

			return err
		}

		return r.CheckWithProfile(ctx, profile)
	}

	return r.runProbe(ctx, host, port)
}

// CheckWithProfile evaluates profile and runs the ROBOT probe when TLS 1.0-1.2 is supported
// and the leaf certificate public key (when present) is an RSA key.
//
// Note: the absence of static RSA cipher suites in profile.SupportedCipherSuites is
// intentionally NOT a short-circuit condition — TLS_RSA_WITH_AES_256_CBC_SHA256 is not
// probed by Go's crypto/tls cipher list in tlsprofile, so relying on it would cause
// false negatives.
func (r *ROBOT) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	r.reset()

	if err := ctx.Err(); err != nil {
		r.Vulnerable = result.Error

		return err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		r.Vulnerable = result.Error

		return errors.New("valid TLS profile with host and port is required")
	}

	if !profile.SupportsVersion(ftls.VersionTLS10) &&
		!profile.SupportsVersion(ftls.VersionTLS11) &&
		!profile.SupportsVersion(ftls.VersionTLS12) {
		r.Vulnerable = result.NotVulnerable

		return nil
	}

	if pub := profile.PublicKey(); pub != nil {
		if _, ok := pub.(*rsa.PublicKey); !ok {
			r.Vulnerable = result.NotVulnerable

			return nil
		}
	}

	return r.runProbe(ctx, profile.Host, profile.Port)
}

func (r *ROBOT) runProbe(ctx context.Context, host, port string) error {
	probeFn := r.probeVectorFn()
	validSig, err := probeFn(ctx, host, port, vectorValid)
	if err != nil {
		if errors.Is(err, errRSANotSupported) {
			r.Vulnerable = result.NotVulnerable

			return nil
		}

		r.Vulnerable = result.Error

		return err
	}

	sigs := make(map[probeVector]string, len(allMalformedVectors)+1)
	sigs[vectorValid] = validSig

	for _, vec := range allMalformedVectors {
		sig, probeErr := probeFn(ctx, host, port, vec)
		if probeErr != nil {
			if errors.Is(probeErr, errRSANotSupported) {
				r.Vulnerable = result.NotVulnerable

				return nil
			}

			r.Vulnerable = result.Error

			return probeErr
		}

		sigs[vec] = sig
	}

	vecA, vecB, differs := findDifferingPair(sigs)
	if !differs {
		r.Vulnerable = result.NotVulnerable

		return nil
	}

	// Confirm the observed difference once to guard against transient network noise.
	confirmA, err := probeFn(ctx, host, port, vecA)
	if err != nil {
		r.Vulnerable = result.Error

		return err
	}

	confirmB, err := probeFn(ctx, host, port, vecB)
	if err != nil {
		r.Vulnerable = result.Error

		return err
	}

	if confirmA != confirmB {
		r.Vulnerable = result.Vulnerable
	} else {
		r.Vulnerable = result.NotVulnerable
	}

	return nil
}

func findDifferingPair(sigs map[probeVector]string) (probeVector, probeVector, bool) {
	baseSig := sigs[vectorValid]
	for _, vec := range allMalformedVectors {
		if sigs[vec] != baseSig {
			return vectorValid, vec, true
		}
	}

	for i := 0; i < len(allMalformedVectors); i++ {
		for j := i + 1; j < len(allMalformedVectors); j++ {
			a, b := allMalformedVectors[i], allMalformedVectors[j]
			if sigs[a] != sigs[b] {
				return a, b, true
			}
		}
	}

	return vectorValid, vectorValid, false
}

type serverHandshakeInfo struct {
	version     uint16
	cipherSuite uint16
	certMsg     []byte
}

func (r *ROBOT) probeVectorSignature(ctx context.Context, host, port string, vector probeVector) (string, error) {
	conn, info, err := r.openAndReadServerHandshake(ctx, host, port)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	pub, err := extractRSAPublicKey(info.certMsg)
	if err != nil {
		return "", err
	}

	flight, err := buildKeyExchangeFlight(pub, info.version, info.cipherSuite, vector)
	if err != nil {
		return "", err
	}

	if err = tlsutil.ApplyDeadline(ctx, conn, 2*time.Second); err != nil {
		return "", err
	}

	if _, err = conn.Write(flight); err != nil {
		if tlsutil.IsConnectionClosed(err) {
			return "closed", nil
		}

		return "", err
	}

	if err = tlsutil.ApplyDeadline(ctx, conn, defaultReadTimeout); err != nil {
		return "", err
	}

	return readBehaviorSignature(conn)
}

func (r *ROBOT) openAndReadServerHandshake(ctx context.Context, host, port string) (net.Conn, *serverHandshakeInfo, error) {
	target := net.JoinHostPort(host, port)
	conn, err := r.dialFunc()(ctx, "tcp", target)
	if err != nil {
		return nil, nil, err
	}

	if err = r.startTLSFunc()(ctx, conn, port); err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	clientHello, err := buildClientHello(host)
	if err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	if err = tlsutil.ApplyDeadline(ctx, conn, 2*time.Second); err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	if _, err = conn.Write(clientHello); err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	info, err := waitForServerHandshake(ctx, conn)
	if err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	return conn, info, nil
}

func waitForServerHandshake(ctx context.Context, conn net.Conn) (*serverHandshakeInfo, error) {
	info := &serverHandshakeInfo{
		version: ftls.VersionTLS12,
	}

	var (
		handshakeBuf []byte
		serverDone   bool
	)

	for !serverDone {
		if err := tlsutil.ApplyDeadline(ctx, conn, 2*time.Second); err != nil {
			return nil, err
		}

		recordType, _, body, err := tlsutil.ReadTLSRecord(conn)
		if err != nil {
			return nil, err
		}

		if recordType == tlsutil.RecordTypeAlert {
			return nil, errRSANotSupported
		}

		if recordType != tlsutil.RecordTypeHandshake {
			continue
		}

		handshakeBuf = append(handshakeBuf, body...)
		for len(handshakeBuf) >= 4 {
			msgType := handshakeBuf[0]
			msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
			if 4+msgLen > len(handshakeBuf) {
				break
			}

			msg := handshakeBuf[:4+msgLen]
			handshakeBuf = handshakeBuf[4+msgLen:]

			switch msgType {
			case handshakeTypeServerHello:
				sh := &ftls.ServerHelloMsg{}
				if sh.Unmarshal(msg) {
					info.version = sh.Vers
					info.cipherSuite = sh.CipherSuite
				}
			case handshakeTypeCertificate:
				info.certMsg = append([]byte(nil), msg...)
			case handshakeTypeServerDone:
				serverDone = true
			}
		}
	}

	if len(info.certMsg) == 0 {
		return nil, errRSANotSupported
	}

	return info, nil
}

func extractRSAPublicKey(certMsg []byte) (*rsa.PublicKey, error) {
	if len(certMsg) < 7 || certMsg[0] != handshakeTypeCertificate {
		return nil, errors.New("invalid certificate message")
	}

	bodyLen := int(certMsg[1])<<16 | int(certMsg[2])<<8 | int(certMsg[3])
	if len(certMsg) < 4+bodyLen {
		return nil, errors.New("certificate message length mismatch")
	}

	body := certMsg[4 : 4+bodyLen]
	cert, err := tlsutil.ExtractLeafCertificate(body)
	if err != nil {
		return nil, err
	}

	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errRSANotSupported
	}

	return pub, nil
}

func buildKeyExchangeFlight(pub *rsa.PublicKey, version, cipherSuite uint16, vector probeVector) ([]byte, error) {
	cke, err := buildClientKeyExchange(pub, version, vector)
	if err != nil {
		return nil, err
	}

	ccs := []byte{
		tlsutil.RecordTypeChangeCipherSpec,
		byte(version >> 8),
		byte(version & 0xff),
		0x00, 0x01,
		0x01,
	}

	finLen := dummyFinishedLength(version, cipherSuite)
	dummyFin := make([]byte, finLen)
	if _, err = rand.Read(dummyFin); err != nil {
		return nil, err
	}

	finRecord, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, dummyFin)
	if err != nil {
		return nil, err
	}

	flight := make([]byte, 0, len(cke)+len(ccs)+len(finRecord))
	flight = append(flight, cke...)
	flight = append(flight, ccs...)
	flight = append(flight, finRecord...)

	return flight, nil
}

func dummyFinishedLength(version, cipherSuite uint16) int {
	switch cipherSuite {
	case ftls.TLS_RSA_WITH_AES_128_GCM_SHA256, ftls.TLS_RSA_WITH_AES_256_GCM_SHA384:
		// 8-byte explicit nonce + 16-byte Finished + 16-byte GCM tag.
		return 40
	case ftls.TLS_RSA_WITH_AES_128_CBC_SHA256, ftls.TLS_RSA_WITH_AES_256_CBC_SHA256:
		if version >= ftls.VersionTLS11 {
			return 80
		}

		return 64
	case ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		if version >= ftls.VersionTLS11 {
			return 48
		}

		return 40
	default:
		if version >= ftls.VersionTLS11 {
			return 64
		}

		return 48
	}
}

func buildClientKeyExchange(pub *rsa.PublicKey, version uint16, vector probeVector) ([]byte, error) {
	padded, err := buildPKCS1PaddedBlock(pub.Size(), version, vector)
	if err != nil {
		return nil, err
	}

	encrypted, err := rsaEncryptModN(pub, padded)
	if err != nil {
		return nil, err
	}

	if len(encrypted) > math.MaxUint16 {
		return nil, fmt.Errorf("encrypted premaster secret too large: %d bytes", len(encrypted))
	}

	body := make([]byte, 2+len(encrypted))
	binary.BigEndian.PutUint16(body[:2], uint16(len(encrypted))) // #nosec G115 -- checked against math.MaxUint16.
	copy(body[2:], encrypted)

	bodyLen := len(body)
	if bodyLen > 0xffffff {
		return nil, fmt.Errorf("client key exchange body too large: %d bytes", bodyLen)
	}

	var bodyLenBuf [4]byte
	binary.BigEndian.PutUint32(bodyLenBuf[:], uint32(bodyLen))

	handshake := make([]byte, 4+bodyLen)
	handshake[0] = handshakeTypeClientKeyExchg
	copy(handshake[1:4], bodyLenBuf[1:4])
	copy(handshake[4:], body)

	return tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, handshake)
}

func buildPKCS1PaddedBlock(k int, version uint16, vector probeVector) ([]byte, error) {
	if k < 64 {
		return nil, fmt.Errorf("RSA modulus too small: %d bytes", k)
	}

	block := make([]byte, k)
	fillNonZero := func(dst []byte) error {
		if _, err := rand.Read(dst); err != nil {
			return err
		}
		for i := range dst {
			if dst[i] == 0 {
				dst[i] = 0x01
			}
		}

		return nil
	}

	switch vector {
	case vectorValid:
		block[0] = 0x00
		block[1] = 0x02
		if err := fillNonZero(block[2 : k-49]); err != nil {
			return nil, err
		}
		block[k-49] = 0x00
		block[k-48] = byte(version >> 8)
		block[k-47] = byte(version & 0xff)
		if _, err := rand.Read(block[k-46:]); err != nil {
			return nil, err
		}
	case vectorWrongVersion:
		block[0] = 0x00
		block[1] = 0x02
		if err := fillNonZero(block[2 : k-49]); err != nil {
			return nil, err
		}
		block[k-49] = 0x00
		block[k-48] = 0x02
		block[k-47] = 0x02
		if _, err := rand.Read(block[k-46:]); err != nil {
			return nil, err
		}
	case vectorMissingZero:
		block[0] = 0x00
		block[1] = 0x02
		if err := fillNonZero(block[2:]); err != nil {
			return nil, err
		}
	case vectorWrongPMSLen:
		block[0] = 0x00
		block[1] = 0x02
		if err := fillNonZero(block[2 : k-51]); err != nil {
			return nil, err
		}
		block[k-51] = 0x00
		if err := fillNonZero(block[k-50:]); err != nil {
			return nil, err
		}
	case vectorZeroInPrefix:
		block[0] = 0x00
		block[1] = 0x02
		block[2] = 0x00
		if err := fillNonZero(block[3:]); err != nil {
			return nil, err
		}
	case vectorBadBlockType:
		block[0] = 0x00
		block[1] = 0x01
		if err := fillNonZero(block[2 : k-49]); err != nil {
			return nil, err
		}
		block[k-49] = 0x00
		block[k-48] = byte(version >> 8)
		block[k-47] = byte(version & 0xff)
		if _, err := rand.Read(block[k-46:]); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown robot probe vector: %d", vector)
	}

	return block, nil
}

// rsaEncryptModN computes m^e mod N so the resulting ciphertext is strictly in [0, N).
func rsaEncryptModN(pub *rsa.PublicKey, padded []byte) ([]byte, error) {
	if pub == nil || pub.N == nil {
		return nil, errors.New("missing RSA public key modulus")
	}

	m := new(big.Int).SetBytes(padded)
	if m.Cmp(pub.N) >= 0 {
		m.Mod(m, pub.N)
	}

	e := big.NewInt(int64(pub.E))
	c := new(big.Int).Exp(m, e, pub.N)

	out := make([]byte, pub.Size())
	c.FillBytes(out)

	return out, nil
}

func buildClientHello(host string) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	msg := &ftls.ClientHelloMsg{
		Vers:               ftls.VersionTLS12,
		Random:             random,
		SessionId:          []byte{},
		ServerName:         tlsutil.ServerNameFromHost(host),
		CipherSuites:       staticRSACipherSuites,
		CompressionMethods: []uint8{ftls.CompressionNone},
		SupportedSignatureAlgorithms: []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		},
	}

	hello, err := msg.MarshalMsg(false)
	if err != nil {
		return nil, err
	}

	return tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, ftls.VersionTLS12, hello)
}

func readBehaviorSignature(conn net.Conn) (string, error) {
	recordType, _, body, err := tlsutil.ReadTLSRecord(conn)
	if err != nil {
		if tlsutil.IsConnectionClosed(err) {
			return "closed", nil
		}

		if tlsutil.IsTimeoutError(err) {
			return "timeout", nil
		}

		return "", err
	}

	if recordType == tlsutil.RecordTypeAlert && len(body) >= 2 {
		return fmt.Sprintf("alert:%d:%d", body[0], body[1]), nil
	}

	return fmt.Sprintf("record:%d", recordType), nil
}
