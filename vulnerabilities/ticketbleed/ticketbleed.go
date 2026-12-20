package ticketbleed

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"syscall"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"

	defaultCheckTimeout = 15 * time.Second

	recordTypeChangeCipherSpec uint8 = 0x14
	recordTypeAlert            uint8 = 0x15
	recordTypeHandshake        uint8 = 0x16

	alertLevelFatal uint8 = 2
)

// dialContextFunc, startTLSFunc, and probeFunc are package-level for deterministic tests.
var dialContextFunc = (&net.Dialer{}).DialContext
var startTLSFunc = starttls.StartTLS
var probeFunc = probeTicketbleed

// Ticketbleed checks for CVE-2016-9244 (F5 BIG-IP Session Ticket memory leak).
type Ticketbleed struct {
	Vulnerable string `json:"vulnerable"`
}

// Check runs the two-handshake Ticketbleed (CVE-2016-9244) resumption probe.
func (t *Ticketbleed) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return t.CheckContext(ctx, host, port)
}

// CheckContext runs the Ticketbleed probe using ctx for cancellation and deadlines.
func (t *Ticketbleed) CheckContext(ctx context.Context, host, port string) error {
	isVuln, err := probeFunc(ctx, host, port)
	if err != nil {
		t.Vulnerable = testFailed

		return err
	}

	if isVuln {
		t.Vulnerable = vulnerable
	} else {
		t.Vulnerable = notVulnerable
	}

	return nil
}

type ticketParams struct {
	version              uint16
	cipherSuite          uint16
	ticket               []byte
	extendedMasterSecret bool
}

func probeTicketbleed(ctx context.Context, host, port string) (bool, error) {
	params, err := acquireSessionTicket(ctx, host, port)
	if err != nil {
		var tlsAlert tls.AlertError
		if errors.As(err, &tlsAlert) {
			return false, nil
		}

		return false, err
	}

	if params == nil || len(params.ticket) == 0 {
		return false, nil
	}

	sid1, sawCert1, err := probeResumption(ctx, host, port, params, []byte{0x01})
	if err != nil {
		return false, err
	}

	if !isLeakedSessionID(sid1, 0x01, sawCert1) {
		return false, nil
	}

	sid2, sawCert2, err := probeResumption(ctx, host, port, params, []byte{0x02})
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

func acquireSessionTicket(ctx context.Context, host, port string) (*ticketParams, error) {
	target := net.JoinHostPort(host, port)
	conn, err := dialContextFunc(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}

	if err = startTLSFunc(ctx, conn, port); err != nil {
		_ = conn.Close()

		return nil, err
	}

	tap := &ticketTapConn{Conn: conn}
	cfg := &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS12,
		ServerName:         serverNameFromHost(host),
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
		CipherSuites:       allGoTLS10to12CipherSuites(),
	}

	tlsConn := tls.Client(tap, cfg)
	defer tlsConn.Close()

	if err = tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}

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

func probeResumption(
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
	conn, err := dialContextFunc(ctx, "tcp", target)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()

	if err = startTLSFunc(ctx, conn, port); err != nil {
		return nil, false, err
	}

	if err = applyContextDeadline(conn, ctx); err != nil {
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

	msg := &ftls.ClientHelloMsg{
		Vers:                 params.version,
		Random:               random,
		SessionId:            sessionID,
		ServerName:           serverNameFromHost(host),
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

	if len(helloBytes) > math.MaxUint16 {
		return nil, fmt.Errorf("client hello too large: %d bytes", len(helloBytes))
	}

	record := make([]byte, 5+len(helloBytes))
	record[0] = recordTypeHandshake
	binary.BigEndian.PutUint16(record[1:3], params.version)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(helloBytes))) // #nosec G115 -- checked against math.MaxUint16.
	copy(record[5:], helloBytes)

	return record, nil
}

func readResumptionResponse(conn net.Conn) ([]byte, bool, error) {
	var (
		header         [5]byte
		handshakeBuf   []byte
		echoedID       []byte
		gotServerHello bool
		sawCertificate bool
	)

	for {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			if gotServerHello && isBenignCloseOrTimeout(err) {
				return echoedID, sawCertificate, nil
			}

			return nil, false, err
		}

		recType := header[0]
		length := int(binary.BigEndian.Uint16(header[3:5]))
		payload := make([]byte, length)

		if _, err := io.ReadFull(conn, payload); err != nil {
			if gotServerHello && isBenignCloseOrTimeout(err) {
				return echoedID, sawCertificate, nil
			}

			return nil, false, err
		}

		switch recType {
		case recordTypeChangeCipherSpec:
			if gotServerHello {
				return echoedID, sawCertificate, nil
			}
		case recordTypeAlert:
			if len(payload) == 2 && (payload[0] == alertLevelFatal || !gotServerHello) {
				if gotServerHello {
					return echoedID, sawCertificate, nil
				}

				return nil, false, fmt.Errorf("tls alert: level=%d description=%d", payload[0], payload[1])
			}
		case recordTypeHandshake:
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
		case recordTypeHandshake:
			c.serverHandshakeBuf = append(c.serverHandshakeBuf, body...)
			c.parseHandshakeMessages()
		case recordTypeChangeCipherSpec:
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

func serverNameFromHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}

	return host
}

func applyContextDeadline(conn net.Conn, ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetDeadline(deadline)
	}

	return nil
}

func isBenignCloseOrTimeout(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}

	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}
