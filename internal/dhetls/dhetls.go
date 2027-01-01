package dhetls

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

const (
	handshakeTypeCertificateRequest uint8 = 0x0d
	handshakeTypeClientKeyExchange  uint8 = 0x10

	alertDescCloseNotify uint8 = 0

	maxDHExponentBits = 256
	maxDHPrimeBits    = 8192
)

var (
	bigOne = big.NewInt(1)
	bigTwo = big.NewInt(2)
	maxDHX = new(big.Int).Lsh(bigOne, maxDHExponentBits)
)

// HandshakeParams exposes the negotiated secrets needed by callers that
// craft or inspect the client's encrypted Finished record.
type HandshakeParams struct {
	Version      uint16
	CipherSuite  uint16
	MasterSecret []byte
	ClientRandom []byte
	ServerRandom []byte
}

// Config configures a minimal TLS 1.0-1.2 DHE client handshake.
type Config struct {
	MinVersion           uint16
	MaxVersion           uint16
	ServerName           string
	CipherSuites         []uint16
	SecureRenegotiation  bool
	RequestSessionTicket bool
	ExtendedMasterSecret bool

	// EncryptFinished, if non-nil, builds the full framed encrypted client Finished
	// TLS record and stops the handshake immediately after writing it.
	EncryptFinished func(params HandshakeParams, finishedPlaintext []byte) ([]byte, error)
}

// Conn implements a minimal TLS 1.0-1.2 DHE client connection for vulnerability probes.
// Certificate signatures are intentionally not verified (matching InsecureSkipVerify).
type Conn struct {
	conn net.Conn
	cfg  Config

	version              uint16
	cipherSuite          uint16
	masterSecret         []byte
	clientRandom         []byte
	serverRandom         []byte
	clientVerifyData     []byte
	secureRenegotiation  bool
	extendedMasterSecret bool
	sessionTicket        []byte

	session *RecordSession
	readBuf []byte
}

// Client returns a new DHE TLS client connection wrapping conn.
func Client(conn net.Conn, cfg Config) *Conn {
	return &Conn{conn: conn, cfg: cfg}
}

// Version returns the negotiated TLS version.
func (c *Conn) Version() uint16 { return c.version }

// CipherSuite returns the negotiated cipher suite ID.
func (c *Conn) CipherSuite() uint16 { return c.cipherSuite }

// MasterSecret returns a copy of the derived 48-byte master secret.
func (c *Conn) MasterSecret() []byte { return append([]byte(nil), c.masterSecret...) }

// ClientRandom returns a copy of the 32-byte client random.
func (c *Conn) ClientRandom() []byte { return append([]byte(nil), c.clientRandom...) }

// ServerRandom returns a copy of the 32-byte server random.
func (c *Conn) ServerRandom() []byte { return append([]byte(nil), c.serverRandom...) }

// ClientVerifyData returns a copy of the 12-byte client Finished verify_data.
func (c *Conn) ClientVerifyData() []byte { return append([]byte(nil), c.clientVerifyData...) }

// SecureRenegotiation reports whether the server echoed RFC 5746 renegotiation_info.
func (c *Conn) SecureRenegotiation() bool { return c.secureRenegotiation }

// ExtendedMasterSecret reports whether RFC 7627 extended_master_secret was negotiated.
func (c *Conn) ExtendedMasterSecret() bool { return c.extendedMasterSecret }

// SessionTicket returns a copy of the RFC 5077 session ticket received during the handshake.
func (c *Conn) SessionTicket() []byte { return append([]byte(nil), c.sessionTicket...) }

// ClientSeq returns the current client write record sequence number.
func (c *Conn) ClientSeq() uint64 {
	if c.session == nil {
		return 0
	}

	return c.session.clientSeq
}

// ServerSeq returns the current server read record sequence number.
func (c *Conn) ServerSeq() uint64 {
	if c.session == nil {
		return 0
	}

	return c.session.serverSeq
}

// ClientLastCipherTail returns a copy of the trailing bytes of the last client ciphertext record.
func (c *Conn) ClientLastCipherTail() []byte {
	if c.session == nil {
		return nil
	}

	return append([]byte(nil), c.session.clientLastCipherTail...)
}

// ServerLastCipherTail returns a copy of the trailing bytes of the last server ciphertext record.
func (c *Conn) ServerLastCipherTail() []byte {
	if c.session == nil {
		return nil
	}

	return append([]byte(nil), c.session.serverLastCipherTail...)
}

// Close closes the underlying connection.
func (c *Conn) Close() error { return c.conn.Close() }

// SetDeadline delegates to the underlying connection.
func (c *Conn) SetDeadline(t time.Time) error { return c.conn.SetDeadline(t) }

// SetReadDeadline delegates to the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// SetWriteDeadline delegates to the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

// HandshakeContext performs a TLS 1.0-1.2 DHE handshake using ctx for cancellation and deadlines.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	minVer, maxVer, offered, err := normalizeConfig(c.cfg)
	if err != nil {
		return err
	}

	cancelDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(cancelDone)
		_ = c.conn.SetDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-cancelDone
		}
	}()

	clientRandom := make([]byte, 32)
	if _, err = rand.Read(clientRandom); err != nil {
		return err
	}
	c.clientRandom = clientRandom

	clientHello := &ftls.ClientHelloMsg{
		Vers:                         maxVer,
		Random:                       clientRandom,
		SessionId:                    []byte{},
		CipherSuites:                 offered,
		CompressionMethods:           []uint8{ftls.CompressionNone},
		ServerName:                   c.cfg.ServerName,
		SecureRenegotiationSupported: c.cfg.SecureRenegotiation,
		TicketSupported:              c.cfg.RequestSessionTicket,
		ExtendedMasterSecret:         c.cfg.ExtendedMasterSecret,
	}
	if maxVer >= tls.VersionTLS12 {
		clientHello.SupportedSignatureAlgorithms = defaultSignatureSchemes()
	}

	chBytes, err := clientHello.MarshalMsg(false)
	if err != nil {
		return fmt.Errorf("dhetls: marshal ClientHello: %w", err)
	}

	// Use TLS 1.0 record version for ClientHello per RFC 5246 Appendix E.1 compatibility.
	chRecord, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, tls.VersionTLS10, chBytes)
	if err != nil {
		return err
	}

	if _, err = c.conn.Write(chRecord); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		return err
	}

	transcript := append([]byte(nil), chBytes...)

	flight1, err := c.readServerFlight1(minVer, maxVer, offered, &transcript)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		return err
	}

	ycBytes, preMasterSecret, err := computeDHExchange(flight1.dhP, flight1.dhG, flight1.dhYs)
	if err != nil {
		return err
	}

	var flight2 []byte
	if flight1.certRequested {
		emptyCert := []byte{ftls.TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		transcript = append(transcript, emptyCert...)
		rec, buildErr := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, c.version, emptyCert)
		if buildErr != nil {
			return buildErr
		}
		flight2 = append(flight2, rec...)
	}

	ckeMsg, err := buildClientKeyExchange(ycBytes)
	if err != nil {
		return err
	}
	transcript = append(transcript, ckeMsg...)
	ckeRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, c.version, ckeMsg)
	if err != nil {
		return err
	}
	flight2 = append(flight2, ckeRec...)

	spec, ok := lookupSuiteSpec(c.cipherSuite)
	if !ok {
		return fmt.Errorf("dhetls: unsupported suite 0x%04x", c.cipherSuite)
	}

	masterSecret, err := deriveMasterSecret(c.version, spec.prfSHA384, preMasterSecret, c.clientRandom, c.serverRandom, c.extendedMasterSecret, transcript)
	if err != nil {
		return err
	}
	c.masterSecret = masterSecret

	clientVerify, err := computeVerifyData(c.version, spec.prfSHA384, masterSecret, []byte("client finished"), transcript)
	if err != nil {
		return err
	}
	c.clientVerifyData = clientVerify

	finishedPlaintext := make([]byte, 0, 16)
	finishedPlaintext = append(finishedPlaintext, ftls.TypeFinished, 0x00, 0x00, 0x0c)
	finishedPlaintext = append(finishedPlaintext, clientVerify...)
	transcript = append(transcript, finishedPlaintext...)

	session, err := NewRecordSession(c.version, c.cipherSuite, masterSecret, c.clientRandom, c.serverRandom)
	if err != nil {
		return err
	}
	c.session = session

	ccsRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, c.version, []byte{0x01})
	if err != nil {
		return err
	}
	flight2 = append(flight2, ccsRec...)

	var finRec []byte
	if c.cfg.EncryptFinished != nil {
		params := HandshakeParams{
			Version:      c.version,
			CipherSuite:  c.cipherSuite,
			MasterSecret: c.MasterSecret(),
			ClientRandom: c.ClientRandom(),
			ServerRandom: c.ServerRandom(),
		}
		finRec, err = c.cfg.EncryptFinished(params, append([]byte(nil), finishedPlaintext...))
	} else {
		finRec, err = c.session.EncryptClientRecord(tlsutil.RecordTypeHandshake, finishedPlaintext)
	}
	if err != nil {
		return err
	}
	flight2 = append(flight2, finRec...)

	if _, err = c.conn.Write(flight2); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		return err
	}

	if c.cfg.EncryptFinished != nil {
		return nil
	}

	if err = c.readServerFlight2(spec.prfSHA384, &transcript); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		return err
	}

	return nil
}

// Read reads decrypted TLS ApplicationData from the connection.
func (c *Conn) Read(p []byte) (int, error) {
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		if len(c.readBuf) == 0 {
			c.readBuf = nil
		}

		return n, nil
	}

	if c.session == nil {
		return 0, errors.New("dhetls: handshake not completed")
	}

	for {
		recType, _, body, err := tlsutil.ReadTLSRecord(c.conn)
		if err != nil {
			return 0, err
		}

		pt, err := c.session.DecryptServerRecord(recType, body)
		if err != nil {
			return 0, err
		}

		switch recType {
		case tlsutil.RecordTypeAlert:
			if len(pt) >= 2 && pt[1] == alertDescCloseNotify {
				return 0, io.EOF
			}
			if len(pt) >= 2 {
				return 0, &tlsutil.AlertError{Level: pt[0], Description: pt[1], PayloadLen: 2}
			}

			return 0, &tlsutil.AlertError{Malformed: true, PayloadLen: len(pt)}
		case tlsutil.RecordTypeApplicationData:
			if len(pt) == 0 {
				continue
			}
			n := copy(p, pt)
			if n < len(pt) {
				c.readBuf = append(c.readBuf[:0], pt[n:]...)
			}

			return n, nil
		}
	}
}

type serverFlight1 struct {
	dhP           *big.Int
	dhG           *big.Int
	dhYs          *big.Int
	certRequested bool
}

func (c *Conn) readServerFlight1(minVer, maxVer uint16, offered []uint16, transcript *[]byte) (*serverFlight1, error) {
	hr := tlsutil.NewHandshakeReader(c.conn)
	var (
		gotSH  bool
		gotSKE bool
		flight serverFlight1
	)

	for {
		msg, err := hr.Next()
		if err != nil {
			return nil, err
		}

		*transcript = append(*transcript, msg.Raw...)

		switch msg.Type {
		case ftls.TypeServerHello:
			if gotSH {
				return nil, errors.New("dhetls: duplicate ServerHello")
			}

			sh := &ftls.ServerHelloMsg{}
			if !sh.Unmarshal(msg.Raw) {
				return nil, errors.New("dhetls: failed to unmarshal ServerHello")
			}

			if sh.Vers < minVer || sh.Vers > maxVer {
				return nil, fmt.Errorf("dhetls: server selected unsupported version 0x%04x", sh.Vers)
			}
			if sh.CompressionMethod != ftls.CompressionNone {
				return nil, fmt.Errorf("dhetls: server selected unsupported compression %d", sh.CompressionMethod)
			}
			spec, ok := lookupSuiteSpec(sh.CipherSuite)
			if !ok || !slices.Contains(offered, sh.CipherSuite) || (spec.tls12Only && sh.Vers < tls.VersionTLS12) {
				return nil, fmt.Errorf("dhetls: server selected unsupported cipher suite 0x%04x", sh.CipherSuite)
			}

			c.version = sh.Vers
			c.cipherSuite = sh.CipherSuite
			c.serverRandom = append([]byte(nil), sh.Random...)
			c.secureRenegotiation = sh.SecureRenegotiationSupported
			c.extendedMasterSecret = sh.ExtendedMasterSecret
			gotSH = true

		case ftls.TypeServerKeyExchange:
			if !gotSH {
				return nil, errors.New("dhetls: ServerKeyExchange received before ServerHello")
			}

			p, g, ys, parseErr := parseServerDHParams(msg.Body)
			if parseErr != nil {
				return nil, parseErr
			}
			flight.dhP = p
			flight.dhG = g
			flight.dhYs = ys
			gotSKE = true

		case handshakeTypeCertificateRequest:
			flight.certRequested = true

		case ftls.TypeServerHelloDone:
			if !gotSH || !gotSKE {
				return nil, errors.New("dhetls: incomplete ServerHello/ServerKeyExchange flight")
			}

			return &flight, nil
		}
	}
}

func (c *Conn) readServerFlight2(prfSHA384 bool, transcript *[]byte) error {
	var (
		serverEncrypted bool
		hsBuf           []byte
	)

	for {
		recType, _, body, err := tlsutil.ReadTLSRecord(c.conn)
		if err != nil {
			return err
		}

		if !serverEncrypted {
			switch recType {
			case tlsutil.RecordTypeAlert:
				if len(body) == 2 {
					return &tlsutil.AlertError{Level: body[0], Description: body[1], PayloadLen: 2}
				}

				return &tlsutil.AlertError{Malformed: true, PayloadLen: len(body)}
			case tlsutil.RecordTypeHandshake:
				hsBuf = append(hsBuf, body...)
				for len(hsBuf) >= 4 {
					msgLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
					if 4+msgLen > len(hsBuf) {
						break
					}
					msgRaw := hsBuf[:4+msgLen]
					msgBody := hsBuf[4 : 4+msgLen]
					hsBuf = hsBuf[4+msgLen:]

					// Per RFC 5077 §3.3, NewSessionTicket is included in the Finished transcript hash.
					*transcript = append(*transcript, msgRaw...)
					if msgRaw[0] == ftls.TypeNewSessionTicket {
						if ticket := parseNewSessionTicket(msgBody); len(ticket) > 0 {
							c.sessionTicket = ticket
						}
					}
				}
			case tlsutil.RecordTypeChangeCipherSpec:
				serverEncrypted = true
			}

			continue
		}

		if recType == tlsutil.RecordTypeAlert && len(body) == 2 {
			return &tlsutil.AlertError{Level: body[0], Description: body[1], PayloadLen: 2}
		}

		pt, err := c.session.DecryptServerRecord(recType, body)
		if err != nil {
			return err
		}

		if recType == tlsutil.RecordTypeAlert {
			if len(pt) >= 2 {
				return &tlsutil.AlertError{Level: pt[0], Description: pt[1], PayloadLen: 2}
			}

			return &tlsutil.AlertError{Malformed: true, PayloadLen: len(pt)}
		}

		if recType == tlsutil.RecordTypeHandshake {
			hsBuf = append(hsBuf, pt...)
			if len(hsBuf) >= 16 {
				if hsBuf[0] != ftls.TypeFinished {
					return fmt.Errorf("dhetls: expected server Finished (0x14), got 0x%02x", hsBuf[0])
				}
				expected, err := computeVerifyData(c.version, prfSHA384, c.masterSecret, []byte("server finished"), *transcript)
				if err != nil {
					return err
				}
				if !hmac.Equal(hsBuf[4:16], expected) {
					return errors.New("dhetls: server Finished verify_data mismatch")
				}

				return nil
			}
		}
	}
}

func normalizeConfig(cfg Config) (uint16, uint16, []uint16, error) {
	minVer := cfg.MinVersion
	if minVer == 0 {
		minVer = tls.VersionTLS10
	}
	maxVer := cfg.MaxVersion
	if maxVer == 0 {
		maxVer = tls.VersionTLS12
	}
	if minVer < tls.VersionTLS10 || maxVer > tls.VersionTLS12 || minVer > maxVer {
		return 0, 0, nil, fmt.Errorf("dhetls: invalid version range 0x%04x..0x%04x", minVer, maxVer)
	}

	var offered []uint16
	if len(cfg.CipherSuites) == 0 {
		offered = CipherSuitesForVersion(maxVer)
	} else {
		seen := make(map[uint16]struct{}, len(cfg.CipherSuites))
		for _, id := range cfg.CipherSuites {
			if _, dup := seen[id]; dup {
				continue
			}
			spec, ok := lookupSuiteSpec(id)
			if !ok {
				continue
			}
			if spec.tls12Only && maxVer < tls.VersionTLS12 {
				continue
			}
			seen[id] = struct{}{}
			offered = append(offered, id)
		}
	}
	if len(offered) == 0 {
		return 0, 0, nil, errors.New("dhetls: no supported DHE cipher suites configured")
	}

	return minVer, maxVer, offered, nil
}

func defaultSignatureSchemes() []ftls.SignatureScheme {
	return []ftls.SignatureScheme{
		ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256, ftls.SignatureScheme(0x0402),
		ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384, ftls.SignatureScheme(0x0502),
		ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512, ftls.SignatureScheme(0x0602),
		ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1, ftls.SignatureScheme(0x0202),
	}
}

func parseServerDHParams(body []byte) (*big.Int, *big.Int, *big.Int, error) {
	pos := 0
	readVec := func(name string) (*big.Int, error) {
		if pos+2 > len(body) {
			return nil, fmt.Errorf("dhetls: truncated %s length", name)
		}
		n := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		if n == 0 || pos+n > len(body) {
			return nil, fmt.Errorf("dhetls: invalid %s length %d", name, n)
		}
		val := new(big.Int).SetBytes(body[pos : pos+n])
		pos += n

		return val, nil
	}

	p, err := readVec("dh_p")
	if err != nil {
		return nil, nil, nil, err
	}
	g, err := readVec("dh_g")
	if err != nil {
		return nil, nil, nil, err
	}
	ys, err := readVec("dh_Ys")
	if err != nil {
		return nil, nil, nil, err
	}

	if p.Cmp(bigTwo) <= 0 {
		return nil, nil, nil, errors.New("dhetls: invalid dh_p")
	}
	if p.Bit(0) == 0 {
		return nil, nil, nil, errors.New("dhetls: invalid even dh_p")
	}
	if p.BitLen() > maxDHPrimeBits {
		return nil, nil, nil, fmt.Errorf("dhetls: dh_p too large (%d bits, max %d)", p.BitLen(), maxDHPrimeBits)
	}
	pMinusOne := new(big.Int).Sub(p, bigOne)
	if g.Cmp(bigTwo) < 0 || g.Cmp(pMinusOne) >= 0 {
		return nil, nil, nil, errors.New("dhetls: invalid dh_g")
	}
	if ys.Cmp(bigOne) <= 0 || ys.Cmp(pMinusOne) >= 0 {
		return nil, nil, nil, errors.New("dhetls: invalid dh_Ys")
	}

	return p, g, ys, nil
}

func computeDHExchange(p, g, ys *big.Int) ([]byte, []byte, error) {
	pMinusTwo := new(big.Int).Sub(p, bigTwo)
	limit := new(big.Int).Set(pMinusTwo)
	if maxDHX.Cmp(limit) < 0 {
		limit.Set(maxDHX)
	}
	if limit.Cmp(bigTwo) <= 0 {
		return nil, nil, errors.New("dhetls: dh_p too small")
	}

	xOffset, err := rand.Int(rand.Reader, new(big.Int).Sub(limit, bigOne))
	if err != nil {
		return nil, nil, err
	}
	x := new(big.Int).Add(xOffset, bigTwo)

	yc := new(big.Int).Exp(g, x, p)
	preMaster := new(big.Int).Exp(ys, x, p)

	return yc.Bytes(), preMaster.Bytes(), nil
}

func buildClientKeyExchange(ycBytes []byte) ([]byte, error) {
	if len(ycBytes) > 0xffff {
		return nil, errors.New("dhetls: client DH public value too large")
	}

	bodyLen := 2 + len(ycBytes)
	msg := make([]byte, 4+bodyLen)
	msg[0] = handshakeTypeClientKeyExchange
	msg[1] = byte(bodyLen >> 16) // #nosec G115 -- bodyLen <= 0x10001.
	msg[2] = byte(bodyLen >> 8)  // #nosec G115 -- bodyLen <= 0x10001.
	msg[3] = byte(bodyLen)       // #nosec G115 -- bodyLen <= 0x10001.
	//gosec:disable G115 -- checked against 0xffff above.
	binary.BigEndian.PutUint16(msg[4:6], uint16(len(ycBytes)))
	copy(msg[6:], ycBytes)

	return msg, nil
}

func deriveMasterSecret(
	version uint16,
	prfSHA384 bool,
	preMasterSecret, clientRandom, serverRandom []byte,
	extended bool,
	transcript []byte,
) ([]byte, error) {
	master := make([]byte, 48)
	if extended {
		sessionHash, err := TranscriptHash(version, prfSHA384, transcript)
		if err != nil {
			return nil, err
		}
		if err = TLSPRF(version, prfSHA384, master, preMasterSecret, []byte("extended master secret"), sessionHash); err != nil {
			return nil, err
		}

		return master, nil
	}

	seed := make([]byte, 64)
	copy(seed[:32], clientRandom)
	copy(seed[32:], serverRandom)
	if err := TLSPRF(version, prfSHA384, master, preMasterSecret, []byte("master secret"), seed); err != nil {
		return nil, err
	}

	return master, nil
}

func computeVerifyData(version uint16, prfSHA384 bool, masterSecret, label, transcript []byte) ([]byte, error) {
	hashBytes, err := TranscriptHash(version, prfSHA384, transcript)
	if err != nil {
		return nil, err
	}
	verify := make([]byte, 12)
	if err = TLSPRF(version, prfSHA384, verify, masterSecret, label, hashBytes); err != nil {
		return nil, err
	}

	return verify, nil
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
