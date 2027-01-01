package ticketbleed

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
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

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*Ticketbleed)(nil)

// Ticketbleed checks for CVE-2016-9244 (F5 BIG-IP Session Ticket memory leak).
type Ticketbleed struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`

	probe func(ctx context.Context, host, port string) (bool, error)
}

// Status returns the result status string for the check.
func (t *Ticketbleed) Status() string {
	return t.Vulnerable
}

func (t *Ticketbleed) reset() {
	t.Vulnerable = ""
}

func (t *Ticketbleed) checkTimeout() time.Duration {
	if t != nil && t.Timeout > 0 {
		return t.Timeout
	}

	return defaultCheckTimeout
}

func (t *Ticketbleed) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if t != nil && t.DialContext != nil {
		return t.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (t *Ticketbleed) startTLSFunc() func(context.Context, net.Conn, string) error {
	if t != nil && t.StartTLS != nil {
		return t.StartTLS
	}

	return starttls.StartTLS
}

func (t *Ticketbleed) probeFn() func(context.Context, string, string) (bool, error) {
	if t != nil && t.probe != nil {
		return t.probe
	}

	return t.probeTicketbleed
}

// Check runs the two-handshake Ticketbleed (CVE-2016-9244) resumption probe.
func (t *Ticketbleed) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), t.checkTimeout())
	defer cancel()

	return t.CheckContext(ctx, host, port)
}

// CheckContext runs the Ticketbleed probe using ctx for cancellation and deadlines.
func (t *Ticketbleed) CheckContext(ctx context.Context, host, port string) error {
	t.reset()

	if host == "" || port == "" {
		t.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		t.Vulnerable = result.Error

		return err
	}

	if t.ProfileBuilder != nil {
		profile, err := t.ProfileBuilder(ctx, host, port)
		if err != nil {
			t.Vulnerable = result.Error

			return err
		}

		return t.CheckWithProfile(ctx, profile)
	}

	return t.runProbe(ctx, host, port)
}

// CheckWithProfile evaluates profile and runs the Ticketbleed probe when TLS 1.0-1.2 is supported.
func (t *Ticketbleed) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	t.reset()

	if err := ctx.Err(); err != nil {
		t.Vulnerable = result.Error

		return err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		t.Vulnerable = result.Error

		return errors.New("valid TLS profile with host and port is required")
	}

	if !profile.SupportsVersion(ftls.VersionTLS10) &&
		!profile.SupportsVersion(ftls.VersionTLS11) &&
		!profile.SupportsVersion(ftls.VersionTLS12) {
		t.Vulnerable = result.NotVulnerable

		return nil
	}

	return t.runProbe(ctx, profile.Host, profile.Port)
}

func (t *Ticketbleed) runProbe(ctx context.Context, host, port string) error {
	isVuln, err := t.probeFn()(ctx, host, port)
	if err != nil {
		t.Vulnerable = result.Error

		return err
	}

	if isVuln {
		t.Vulnerable = result.Vulnerable
	} else {
		t.Vulnerable = result.NotVulnerable
	}

	return nil
}

type ticketParams struct {
	version              uint16
	cipherSuite          uint16
	ticket               []byte
	extendedMasterSecret bool
}

func (t *Ticketbleed) probeTicketbleed(ctx context.Context, host, port string) (bool, error) {
	params, err := t.acquireSessionTicket(ctx, host, port)
	if err != nil {
		var tlsAlert tls.AlertError
		if errors.As(err, &tlsAlert) || tlsutil.IsTLSAlert(err) {
			return false, nil
		}

		return false, err
	}

	if params == nil || len(params.ticket) == 0 {
		return false, nil
	}

	sid1, sawCert1, err := t.probeResumption(ctx, host, port, params, []byte{0x01})
	if err != nil {
		return false, err
	}

	if !isLeakedSessionID(sid1, 0x01, sawCert1) {
		return false, nil
	}

	sid2, sawCert2, err := t.probeResumption(ctx, host, port, params, []byte{0x02})
	if err != nil {
		return false, err
	}

	return isLeakedSessionID(sid2, 0x02, sawCert2), nil
}

func isLeakedSessionID(echoed []byte, sentByte byte, sawCertificate bool) bool {
	if sawCertificate {
		return false
	}

	if len(echoed) != 32 || echoed[0] != sentByte {
		return false
	}

	return !isAllZero(echoed[1:])
}

func isAllZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}

	return true
}

func (t *Ticketbleed) acquireSessionTicket(ctx context.Context, host, port string) (*ticketParams, error) {
	target := net.JoinHostPort(host, port)
	conn, err := t.dialFunc()(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}

	if err = t.startTLSFunc()(ctx, conn, port); err != nil {
		_ = conn.Close()

		return nil, err
	}

	tap := &ticketTapConn{Conn: conn}
	cfg := &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		ServerName:         tlsutil.ServerNameFromHost(host),
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
		CipherSuites:       allGoTLS10to12CipherSuites(),
	}

	tlsConn := tls.Client(tap, cfg)

	if err = tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		if tlsutil.IsTLSAlert(err) {
			return t.acquireSessionTicketDHE(ctx, host, port)
		}

		return nil, err
	}
	defer tlsConn.Close()

	if len(tap.ticket) == 0 {
		return nil, nil
	}

	state := tlsConn.ConnectionState()

	return &ticketParams{
		version:              state.Version,
		cipherSuite:          state.CipherSuite,
		ticket:               append([]byte(nil), tap.ticket...),
		extendedMasterSecret: tap.extendedMasterSecret,
	}, nil
}

func (t *Ticketbleed) acquireSessionTicketDHE(ctx context.Context, host, port string) (*ticketParams, error) {
	target := net.JoinHostPort(host, port)
	conn, err := t.dialFunc()(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}

	if err = t.startTLSFunc()(ctx, conn, port); err != nil {
		_ = conn.Close()

		return nil, err
	}

	dheConn := dhetls.Client(conn, dhetls.Config{
		MinVersion:           tls.VersionTLS10,
		MaxVersion:           tls.VersionTLS12,
		ServerName:           tlsutil.ServerNameFromHost(host),
		CipherSuites:         dhetls.AllCipherSuites(),
		RequestSessionTicket: true,
		ExtendedMasterSecret: true,
	})
	defer dheConn.Close()

	if err = dheConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}

	ticket := dheConn.SessionTicket()
	if len(ticket) == 0 {
		return nil, nil
	}

	return &ticketParams{
		version:              dheConn.Version(),
		cipherSuite:          dheConn.CipherSuite(),
		ticket:               ticket,
		extendedMasterSecret: dheConn.ExtendedMasterSecret(),
	}, nil
}

func (t *Ticketbleed) probeResumption(
	ctx context.Context,
	host, port string,
	params *ticketParams,
	sessionID []byte,
) ([]byte, bool, error) {
	record, err := buildResumptionClientHello(host, params, sessionID)
	if err != nil {
		return nil, false, err
	}

	target := net.JoinHostPort(host, port)
	conn, err := t.dialFunc()(ctx, "tcp", target)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	if err = t.startTLSFunc()(ctx, conn, port); err != nil {
		return nil, false, err
	}

	if err = tlsutil.ApplyContextDeadline(ctx, conn); err != nil {
		return nil, false, err
	}

	if _, err = conn.Write(record); err != nil {
		return nil, false, err
	}

	return readResumptionResponse(conn)
}

func buildResumptionClientHello(host string, params *ticketParams, sessionID []byte) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	ciphers := []uint16{params.cipherSuite}
	for _, id := range allGoTLS10to12CipherSuites() {
		if !slices.Contains(ciphers, id) {
			ciphers = append(ciphers, id)
		}
	}
	if dhetls.IsSupportedSuite(params.cipherSuite) {
		for _, id := range dhetls.AllCipherSuites() {
			if !slices.Contains(ciphers, id) {
				ciphers = append(ciphers, id)
			}
		}
	}

	msg := &ftls.ClientHelloMsg{
		Vers:                 params.version,
		Random:               random,
		SessionId:            sessionID,
		ServerName:           tlsutil.ServerNameFromHost(host),
		CipherSuites:         ciphers,
		CompressionMethods:   []uint8{ftls.CompressionNone},
		TicketSupported:      true,
		SessionTicket:        params.ticket,
		ExtendedMasterSecret: params.extendedMasterSecret,
		SupportedPoints:      []uint8{ftls.PointFormatUncompressed},
		SupportedCurves:      []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521},
	}

	if params.version >= ftls.VersionTLS12 {
		msg.SupportedSignatureAlgorithms = []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		}
	}

	helloBytes, err := msg.MarshalMsg(false)
	if err != nil {
		return nil, err
	}

	return tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, params.version, helloBytes)
}

func readResumptionResponse(conn net.Conn) ([]byte, bool, error) {
	var (
		handshakeBuf   []byte
		echoedID       []byte
		gotServerHello bool
		sawCertificate bool
	)

	for {
		recType, _, payload, err := tlsutil.ReadTLSRecord(conn)
		if err != nil {
			if gotServerHello && tlsutil.IsClosedOrTimeout(err) {
				return echoedID, sawCertificate, nil
			}

			return nil, false, err
		}

		switch recType {
		case tlsutil.RecordTypeChangeCipherSpec:
			if gotServerHello {
				return echoedID, sawCertificate, nil
			}
		case tlsutil.RecordTypeAlert:
			if len(payload) == 2 && (payload[0] == tlsutil.AlertLevelFatal || !gotServerHello) {
				if gotServerHello {
					return echoedID, sawCertificate, nil
				}

				return nil, false, fmt.Errorf("tls alert: level=%d description=%d", payload[0], payload[1])
			}
		case tlsutil.RecordTypeHandshake:
			handshakeBuf = append(handshakeBuf, payload...)
			for len(handshakeBuf) >= 4 {
				msgType := handshakeBuf[0]
				msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
				if 4+msgLen > len(handshakeBuf) {
					break
				}

				msg := handshakeBuf[:4+msgLen]
				handshakeBuf = handshakeBuf[4+msgLen:]

				switch msgType {
				case ftls.TypeServerHello:
					sh := &ftls.ServerHelloMsg{}
					if !sh.Unmarshal(msg) {
						return nil, false, errors.New("failed to unmarshal ServerHello")
					}

					gotServerHello = true
					echoedID = append([]byte(nil), sh.SessionId...)
				case ftls.TypeCertificate:
					return echoedID, true, nil
				case ftls.TypeServerHelloDone:
					return echoedID, sawCertificate, nil
				}
			}
		}
	}
}

type ticketTapConn struct {
	net.Conn

	serverEncrypted      bool
	serverRecordBuf      []byte
	serverHandshakeBuf   []byte
	ticket               []byte
	extendedMasterSecret bool
}

func (c *ticketTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.serverEncrypted {
		c.observeServerBytes(p[:n])
	}

	return n, err
}

func (c *ticketTapConn) observeServerBytes(data []byte) {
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

		switch recType {
		case tlsutil.RecordTypeHandshake:
			c.serverHandshakeBuf = append(c.serverHandshakeBuf, body...)
			c.parseHandshakeMessages()
		case tlsutil.RecordTypeChangeCipherSpec:
			c.serverEncrypted = true

			return
		}
	}
}

func (c *ticketTapConn) parseHandshakeMessages() {
	for len(c.serverHandshakeBuf) >= 4 {
		msgType := c.serverHandshakeBuf[0]
		msgLen := int(c.serverHandshakeBuf[1])<<16 | int(c.serverHandshakeBuf[2])<<8 | int(c.serverHandshakeBuf[3])
		msgTotal := 4 + msgLen
		if len(c.serverHandshakeBuf) < msgTotal {
			break
		}

		msg := c.serverHandshakeBuf[:msgTotal]
		body := c.serverHandshakeBuf[4:msgTotal]
		c.serverHandshakeBuf = c.serverHandshakeBuf[msgTotal:]

		switch msgType {
		case ftls.TypeServerHello:
			sh := &ftls.ServerHelloMsg{}
			if sh.Unmarshal(msg) {
				c.extendedMasterSecret = sh.ExtendedMasterSecret
			}
		case ftls.TypeNewSessionTicket:
			if ticket := parseNewSessionTicket(body); len(ticket) > 0 {
				c.ticket = ticket
			}
		}
	}
}

func parseNewSessionTicket(body []byte) []byte {
	// RFC 5077 §3.3: uint32 lifetime_hint + uint16 ticket_len + ticket[ticket_len]
	if len(body) < 6 {
		return nil
	}

	ticketLen := int(binary.BigEndian.Uint16(body[4:6]))
	if ticketLen == 0 || 6+ticketLen > len(body) {
		return nil
	}

	return append([]byte(nil), body[6:6+ticketLen]...)
}

func allGoTLS10to12CipherSuites() []uint16 {
	all := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	seen := make(map[uint16]struct{}, len(all))
	ids := make([]uint16, 0, len(all))

	for _, suite := range all {
		hasPre13 := slices.Contains(suite.SupportedVersions, tls.VersionTLS10) ||
			slices.Contains(suite.SupportedVersions, tls.VersionTLS11) ||
			slices.Contains(suite.SupportedVersions, tls.VersionTLS12)
		if !hasPre13 {
			continue
		}

		if _, ok := seen[suite.ID]; ok {
			continue
		}

		seen[suite.ID] = struct{}{}
		ids = append(ids, suite.ID)
	}

	return ids
}
