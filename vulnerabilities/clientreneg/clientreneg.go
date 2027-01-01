package clientreneg

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	// ModeNone indicates client-initiated renegotiation was not accepted.
	ModeNone = "none"
	// ModeSecureClientInitiated indicates RFC 5746 secure client-initiated renegotiation was accepted.
	ModeSecureClientInitiated = "secure_client_initiated"
	// ModeInsecureClientInitiated indicates insecure client-initiated renegotiation was accepted.
	ModeInsecureClientInitiated = "insecure_client_initiated"

	defaultCheckTimeout = 15 * time.Second
)

type probeOutcome struct {
	accepted          bool
	secureReneg       bool
	renegotiationMode string
}

var _ result.ProfileChecker = (*ClientInitiatedRenegotiation)(nil)

// ClientInitiatedRenegotiation checks whether a TLS 1.0-1.2 server accepts
// client-initiated renegotiation inside an established encrypted session (CVE-2011-1473).
type ClientInitiatedRenegotiation struct {
	Vulnerable          string                 `json:"vulnerable"`
	SecureRenegotiation bool                   `json:"secureRenegotiation"`
	RenegotiationMode   string                 `json:"renegotiationMode,omitempty"`
	ProfileBuilder      tlsprofile.BuilderFunc `json:"-"`
	DialContext         result.DialFunc        `json:"-"`
	StartTLS            result.StartTLSFunc    `json:"-"`
	Timeout             time.Duration          `json:"-"`

	probe func(ctx context.Context, host, port string) (probeOutcome, error)
}

// Status returns the result status string for the check.
func (c *ClientInitiatedRenegotiation) Status() string {
	return c.Vulnerable
}

func (c *ClientInitiatedRenegotiation) reset() {
	c.Vulnerable = ""
	c.SecureRenegotiation = false
	c.RenegotiationMode = ""
}

func (c *ClientInitiatedRenegotiation) checkTimeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}

	return defaultCheckTimeout
}

func (c *ClientInitiatedRenegotiation) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if c != nil && c.DialContext != nil {
		return c.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (c *ClientInitiatedRenegotiation) startTLSFunc() func(context.Context, net.Conn, string) error {
	if c != nil && c.StartTLS != nil {
		return c.StartTLS
	}

	return starttls.StartTLS
}

func (c *ClientInitiatedRenegotiation) probeFn() func(context.Context, string, string) (probeOutcome, error) {
	if c != nil && c.probe != nil {
		return c.probe
	}

	return c.probeRenegotiation
}

// Check completes an initial TLS handshake and attempts an encrypted renegotiation.
func (c *ClientInitiatedRenegotiation) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.checkTimeout())
	defer cancel()

	return c.CheckContext(ctx, host, port)
}

// CheckContext executes the client-initiated renegotiation check using ctx.
func (c *ClientInitiatedRenegotiation) CheckContext(ctx context.Context, host, port string) error {
	c.reset()

	if host == "" || port == "" {
		c.Vulnerable = result.Error
		c.RenegotiationMode = ModeNone

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		c.Vulnerable = result.Error
		c.RenegotiationMode = ModeNone

		return err
	}

	if c.ProfileBuilder != nil {
		profile, err := c.ProfileBuilder(ctx, host, port)
		if err != nil {
			c.Vulnerable = result.Error
			c.RenegotiationMode = ModeNone

			return err
		}

		return c.CheckWithProfile(ctx, profile)
	}

	return c.runProbe(ctx, host, port)
}

// CheckWithProfile evaluates profile and probes client-initiated renegotiation when TLS 1.0-1.2 is supported.
func (c *ClientInitiatedRenegotiation) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	c.reset()

	if err := ctx.Err(); err != nil {
		c.Vulnerable = result.Error
		c.RenegotiationMode = ModeNone

		return err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		c.Vulnerable = result.Error
		c.RenegotiationMode = ModeNone

		return errors.New("valid TLS profile with host and port is required")
	}

	if !profile.SupportsVersion(ftls.VersionTLS10) &&
		!profile.SupportsVersion(ftls.VersionTLS11) &&
		!profile.SupportsVersion(ftls.VersionTLS12) {
		c.Vulnerable = result.NotVulnerable
		c.SecureRenegotiation = false
		c.RenegotiationMode = ModeNone

		return nil
	}

	return c.runProbe(ctx, profile.Host, profile.Port)
}

func (c *ClientInitiatedRenegotiation) runProbe(ctx context.Context, host, port string) error {
	outcome, err := c.probeFn()(ctx, host, port)
	if err != nil {
		c.Vulnerable = result.Error
		c.SecureRenegotiation = false
		c.RenegotiationMode = ModeNone

		return err
	}

	c.SecureRenegotiation = outcome.secureReneg
	c.RenegotiationMode = outcome.renegotiationMode
	if outcome.accepted {
		c.Vulnerable = result.Vulnerable
	} else {
		c.Vulnerable = result.NotVulnerable
	}

	return nil
}

func (c *ClientInitiatedRenegotiation) probeRenegotiation(ctx context.Context, host, port string) (probeOutcome, error) {
	target := net.JoinHostPort(host, port)
	conn, err := c.dialFunc()(ctx, "tcp", target)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	if err = c.startTLSFunc()(ctx, conn, port); err != nil {
		_ = conn.Close()

		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	var keyLog tlsutil.LockedBuffer
	tap := &renegTapConn{Conn: conn}

	cfg := &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		ServerName:         tlsutil.ServerNameFromHost(host),
		CipherSuites:       supportedCipherSuiteIDs(),
		KeyLogWriter:       &keyLog,
	}

	tlsConn := tls.Client(tap, cfg)

	if err = tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		var tlsAlert tls.AlertError
		if errors.As(err, &tlsAlert) || tlsutil.IsTLSAlert(err) {
			return c.probeRenegotiationDHE(ctx, host, port)
		}

		return probeOutcome{renegotiationMode: ModeNone}, err
	}
	defer tlsConn.Close()

	if !tap.gotServerHello || len(tap.clientFinishedBody) == 0 {
		return probeOutcome{renegotiationMode: ModeNone}, errors.New("incomplete handshake capture for renegotiation probe")
	}

	clientRandom, masterSecret, err := tlsutil.ParseKeyLogMasterSecret(keyLog.Bytes())
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	state := tlsConn.ConnectionState()
	session, err := newRecordSession(state.Version, state.CipherSuite, masterSecret, clientRandom, tap.serverRandom)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	clientVerifyData, err := extractClientVerifyData(session, tap.clientFinishedBody)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	session.syncState(tap.clientSeq, tap.serverSeq, tap.clientLastCipherTail, tap.serverLastCipherTail)

	renegHello, err := buildRenegotiationClientHello(host, state.Version, state.CipherSuite, tap.serverSecureRenegotiation, tap.serverExtendedMasterSecret, clientVerifyData)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	encryptedRecord, err := session.encryptRecord(tlsRecordTypeHandshake, renegHello)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	if err = tlsutil.ApplyContextDeadline(ctx, conn); err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	if _, err = conn.Write(encryptedRecord); err != nil {
		if tlsutil.IsConnectionClosed(err) {
			return probeOutcome{secureReneg: tap.serverSecureRenegotiation, renegotiationMode: ModeNone}, nil
		}

		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	accepted, err := readRenegotiationReply(conn, session)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	outcome := probeOutcome{
		accepted:          accepted,
		secureReneg:       tap.serverSecureRenegotiation,
		renegotiationMode: ModeNone,
	}

	if accepted {
		if tap.serverSecureRenegotiation {
			outcome.renegotiationMode = ModeSecureClientInitiated
		} else {
			outcome.renegotiationMode = ModeInsecureClientInitiated
		}
	}

	return outcome, nil
}

func (c *ClientInitiatedRenegotiation) probeRenegotiationDHE(ctx context.Context, host, port string) (probeOutcome, error) {
	target := net.JoinHostPort(host, port)
	conn, err := c.dialFunc()(ctx, "tcp", target)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	if err = c.startTLSFunc()(ctx, conn, port); err != nil {
		_ = conn.Close()

		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	dheConn := dhetls.Client(conn, dhetls.Config{
		MinVersion:           tls.VersionTLS10,
		MaxVersion:           tls.VersionTLS12,
		ServerName:           tlsutil.ServerNameFromHost(host),
		CipherSuites:         dheCipherSuiteIDs(),
		SecureRenegotiation:  true,
		ExtendedMasterSecret: true,
	})
	defer dheConn.Close()

	if err = dheConn.HandshakeContext(ctx); err != nil {
		if tlsutil.IsTLSAlert(err) {
			return probeOutcome{renegotiationMode: ModeNone}, nil
		}

		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	session, err := newRecordSession(dheConn.Version(), dheConn.CipherSuite(), dheConn.MasterSecret(), dheConn.ClientRandom(), dheConn.ServerRandom())
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}
	session.syncState(dheConn.ClientSeq(), dheConn.ServerSeq(), dheConn.ClientLastCipherTail(), dheConn.ServerLastCipherTail())

	secureReneg := dheConn.SecureRenegotiation()
	renegHello, err := buildRenegotiationClientHello(host, dheConn.Version(), dheConn.CipherSuite(), secureReneg, dheConn.ExtendedMasterSecret(), dheConn.ClientVerifyData())
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	encryptedRecord, err := session.encryptRecord(tlsRecordTypeHandshake, renegHello)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	if err = tlsutil.ApplyContextDeadline(ctx, conn); err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	if _, err = conn.Write(encryptedRecord); err != nil {
		if tlsutil.IsConnectionClosed(err) {
			return probeOutcome{secureReneg: secureReneg, renegotiationMode: ModeNone}, nil
		}

		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	accepted, err := readRenegotiationReply(conn, session)
	if err != nil {
		return probeOutcome{renegotiationMode: ModeNone}, err
	}

	outcome := probeOutcome{
		accepted:          accepted,
		secureReneg:       secureReneg,
		renegotiationMode: ModeNone,
	}

	if accepted {
		if secureReneg {
			outcome.renegotiationMode = ModeSecureClientInitiated
		} else {
			outcome.renegotiationMode = ModeInsecureClientInitiated
		}
	}

	return outcome, nil
}

func extractClientVerifyData(session *recordSession, finishedBody []byte) ([]byte, error) {
	pt, err := session.decryptClientRecordAtSeq(0, tlsRecordTypeHandshake, finishedBody)
	if err != nil {
		return nil, err
	}

	// TLS Finished handshake message: 1-byte type (0x14) + 3-byte length (12) + 12-byte verify_data.
	if len(pt) < 16 || pt[0] != ftls.TypeFinished {
		return nil, errors.New("unexpected decrypted client finished message")
	}

	return append([]byte(nil), pt[4:16]...), nil
}

func buildRenegotiationClientHello(
	host string,
	version, negotiatedSuite uint16,
	secureReneg, extendedMasterSecret bool,
	clientVerifyData []byte,
) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	ciphers := []uint16{negotiatedSuite}
	for _, id := range supportedCipherSuiteIDs() {
		if !slices.Contains(ciphers, id) {
			ciphers = append(ciphers, id)
		}
	}
	for _, id := range dheCipherSuiteIDs() {
		if !slices.Contains(ciphers, id) {
			ciphers = append(ciphers, id)
		}
	}

	msg := &ftls.ClientHelloMsg{
		Vers:                 version,
		Random:               random,
		SessionId:            []byte{},
		ServerName:           tlsutil.ServerNameFromHost(host),
		CipherSuites:         ciphers,
		CompressionMethods:   []uint8{ftls.CompressionNone},
		SupportedPoints:      []uint8{ftls.PointFormatUncompressed},
		SupportedCurves:      []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384},
		ExtendedMasterSecret: extendedMasterSecret,
	}

	if version >= ftls.VersionTLS12 {
		msg.SupportedSignatureAlgorithms = []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		}
	}

	if secureReneg {
		msg.SecureRenegotiationSupported = true
		msg.SecureRenegotiation = clientVerifyData
	}

	return msg.MarshalMsg(false)
}

func readRenegotiationReply(conn net.Conn, session *recordSession) (bool, error) {
	var handshakeBuf []byte

	for {
		recType, _, body, err := tlsutil.ReadTLSRecord(conn)
		if err != nil {
			if tlsutil.IsClosedOrTimeout(err) {
				return false, nil
			}

			return false, err
		}

		plaintext, err := session.decryptServerRecord(recType, body)
		if err != nil {
			return false, err
		}

		switch recType {
		case tlsRecordTypeAlert:
			return false, nil
		case tlsRecordTypeHandshake:
			handshakeBuf = append(handshakeBuf, plaintext...)
			for len(handshakeBuf) >= 4 {
				msgType := handshakeBuf[0]
				msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
				if 4+msgLen > len(handshakeBuf) {
					break
				}

				if msgType == ftls.TypeServerHello {
					return true, nil
				}

				handshakeBuf = handshakeBuf[4+msgLen:]
			}
		}
	}
}
