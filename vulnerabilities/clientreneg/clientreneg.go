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

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

const (
	modeNone                    = "none"
	modeSecureClientInitiated   = "secure_client_initiated"
	modeInsecureClientInitiated = "insecure_client_initiated"

	defaultCheckTimeout = 15 * time.Second
)

type probeOutcome struct {
	accepted          bool
	secureReneg       bool
	renegotiationMode string
}

// ClientInitiatedRenegotiation checks whether a TLS 1.0-1.2 server accepts
// client-initiated renegotiation inside an established encrypted session (CVE-2011-1473).
type ClientInitiatedRenegotiation struct {
	Vulnerable          string                                                               `json:"vulnerable"`
	SecureRenegotiation bool                                                                 `json:"secureRenegotiation"`
	RenegotiationMode   string                                                               `json:"renegotiationMode,omitempty"`
	DialContext         func(ctx context.Context, network, address string) (net.Conn, error) `json:"-"`
	StartTLS            func(ctx context.Context, conn net.Conn, port string) error          `json:"-"`

	probe func(ctx context.Context, host, port string) (probeOutcome, error)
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
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return c.CheckContext(ctx, host, port)
}

// CheckContext executes the client-initiated renegotiation check using ctx.
func (c *ClientInitiatedRenegotiation) CheckContext(ctx context.Context, host, port string) error {
	outcome, err := c.probeFn()(ctx, host, port)
	if err != nil {
		c.Vulnerable = result.Error
		c.SecureRenegotiation = false
		c.RenegotiationMode = modeNone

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
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	if err = c.startTLSFunc()(ctx, conn, port); err != nil {
		_ = conn.Close()

		return probeOutcome{renegotiationMode: modeNone}, err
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
	defer tlsConn.Close()

	if err = tlsConn.HandshakeContext(ctx); err != nil {
		var tlsAlert tls.AlertError
		if errors.As(err, &tlsAlert) || tlsutil.IsTLSAlert(err) {
			return probeOutcome{renegotiationMode: modeNone}, nil
		}

		return probeOutcome{renegotiationMode: modeNone}, err
	}

	if !tap.gotServerHello || len(tap.clientFinishedBody) == 0 {
		return probeOutcome{renegotiationMode: modeNone}, errors.New("incomplete handshake capture for renegotiation probe")
	}

	clientRandom, masterSecret, err := tlsutil.ParseKeyLogMasterSecret(keyLog.Bytes())
	if err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	state := tlsConn.ConnectionState()
	session, err := newRecordSession(state.Version, state.CipherSuite, masterSecret, clientRandom, tap.serverRandom)
	if err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	clientVerifyData, err := extractClientVerifyData(session, tap.clientFinishedBody)
	if err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	session.syncState(tap.clientSeq, tap.serverSeq, tap.clientLastCipherTail, tap.serverLastCipherTail)

	renegHello, err := buildRenegotiationClientHello(host, state.Version, state.CipherSuite, tap.serverSecureRenegotiation, clientVerifyData)
	if err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	encryptedRecord, err := session.encryptRecord(tlsRecordTypeHandshake, renegHello)
	if err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	if err = tlsutil.ApplyContextDeadline(conn, ctx); err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	if _, err = conn.Write(encryptedRecord); err != nil {
		if tlsutil.IsConnectionClosed(err) {
			return probeOutcome{secureReneg: tap.serverSecureRenegotiation, renegotiationMode: modeNone}, nil
		}

		return probeOutcome{renegotiationMode: modeNone}, err
	}

	accepted, err := readRenegotiationReply(conn, session)
	if err != nil {
		return probeOutcome{renegotiationMode: modeNone}, err
	}

	outcome := probeOutcome{
		accepted:          accepted,
		secureReneg:       tap.serverSecureRenegotiation,
		renegotiationMode: modeNone,
	}

	if accepted {
		if tap.serverSecureRenegotiation {
			outcome.renegotiationMode = modeSecureClientInitiated
		} else {
			outcome.renegotiationMode = modeInsecureClientInitiated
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
	secureReneg bool,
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

	msg := &ftls.ClientHelloMsg{
		Vers:               version,
		Random:             random,
		SessionId:          []byte{},
		ServerName:         tlsutil.ServerNameFromHost(host),
		CipherSuites:       ciphers,
		CompressionMethods: []uint8{ftls.CompressionNone},
		SupportedPoints:    []uint8{ftls.PointFormatUncompressed},
		SupportedCurves:    []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384},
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
