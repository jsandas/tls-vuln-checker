package dhetest

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

// RFC 2409 Group 2 (1024-bit MODP safe prime, g = 2).
const rfc2409Group2PrimeHex = "" +
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
	"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
	"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
	"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
	"FFFFFFFFFFFFFFFF"

var (
	group2P, _ = new(big.Int).SetString(rfc2409Group2PrimeHex, 16)
	group2G    = big.NewInt(2)
)

const (
	handshakeTypeCertificateRequest uint8 = 0x0d
	handshakeTypeClientKeyExchange  uint8 = 0x10
)

// ServerConfig configures the in-memory DHE-only TLS 1.0-1.2 test server.
type ServerConfig struct {
	Version               uint16
	CipherSuite           uint16
	CertDER               []byte
	DisableSecureReneg    bool
	DisableEMS            bool
	RequestClientCert     bool
	SessionTicket         []byte
	StopAfterClientFinRec bool
	OnClientFinished      func(conn net.Conn, session *dhetls.RecordSession, recType uint8, payload []byte) error
}

// ServerSession holds the completed server-side DHE TLS state.
type ServerSession struct {
	Conn                 net.Conn
	Version              uint16
	CipherSuite          uint16
	MasterSecret         []byte
	ClientRandom         []byte
	ServerRandom         []byte
	SecureRenegotiation  bool
	ExtendedMasterSecret bool
	Session              *dhetls.RecordSession
}

// Handshake performs a DHE-only TLS 1.0-1.2 server handshake on conn.
// If the client does not offer any supported DHE cipher suite, the server sends
// a fatal handshake_failure alert (0x28) and returns an error.
func Handshake(conn net.Conn, cfg ServerConfig) (*ServerSession, error) {
	hr := tlsutil.NewHandshakeReader(conn)
	chMsg, err := hr.Next()
	if err != nil {
		return nil, err
	}
	if chMsg.Type != ftls.TypeClientHello {
		return nil, fmt.Errorf("dhetest: expected ClientHello, got 0x%02x", chMsg.Type)
	}

	ch := &ftls.ClientHelloMsg{}
	if !ch.Unmarshal(chMsg.Raw) {
		return nil, errors.New("dhetest: failed to unmarshal ClientHello")
	}

	version := cfg.Version
	if version == 0 {
		version = ch.Vers
		if version > tls.VersionTLS12 {
			version = tls.VersionTLS12
		}
	}

	suite := pickSuite(ch.CipherSuites, cfg.CipherSuite, version)
	if suite == 0 {
		_ = sendAlert(conn, version, tlsutil.AlertLevelFatal, 40)

		return nil, errors.New("dhetest: no shared DHE cipher suite")
	}

	serverRandom := make([]byte, 32)
	if _, err = rand.Read(serverRandom); err != nil {
		return nil, err
	}

	secureReneg := ch.SecureRenegotiationSupported && !cfg.DisableSecureReneg
	ems := ch.ExtendedMasterSecret && !cfg.DisableEMS

	sh := &ftls.ServerHelloMsg{
		Vers:                         version,
		Random:                       serverRandom,
		SessionId:                    []byte{},
		CipherSuite:                  suite,
		CompressionMethod:            ftls.CompressionNone,
		SecureRenegotiationSupported: secureReneg,
		ExtendedMasterSecret:         ems,
		TicketSupported:              ch.TicketSupported && len(cfg.SessionTicket) > 0,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		return nil, err
	}

	transcript := append([]byte(nil), chMsg.Raw...)
	transcript = append(transcript, shBytes...)

	var flight1 []byte
	shRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, shBytes)
	if err != nil {
		return nil, err
	}
	flight1 = append(flight1, shRec...)

	certDER := cfg.CertDER
	if len(certDER) == 0 {
		certDER = []byte{0x30, 0x00}
	}
	certMsg := buildCertificateMsg(certDER)
	transcript = append(transcript, certMsg...)
	certRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, certMsg)
	if err != nil {
		return nil, err
	}
	flight1 = append(flight1, certRec...)

	privOffset, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 256))
	if err != nil {
		return nil, err
	}
	serverPriv := new(big.Int).Add(privOffset, big.NewInt(2))
	serverPub := new(big.Int).Exp(group2G, serverPriv, group2P)

	skeMsg := buildServerKeyExchangeMsg(group2P.Bytes(), group2G.Bytes(), serverPub.Bytes())
	transcript = append(transcript, skeMsg...)
	skeRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, skeMsg)
	if err != nil {
		return nil, err
	}
	flight1 = append(flight1, skeRec...)

	if cfg.RequestClientCert {
		crMsg := []byte{handshakeTypeCertificateRequest, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00}
		transcript = append(transcript, crMsg...)
		crRec, buildErr := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, crMsg)
		if buildErr != nil {
			return nil, buildErr
		}
		flight1 = append(flight1, crRec...)
	}

	shdMsg := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
	transcript = append(transcript, shdMsg...)
	shdRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, shdMsg)
	if err != nil {
		return nil, err
	}
	flight1 = append(flight1, shdRec...)

	if _, err = conn.Write(flight1); err != nil {
		return nil, err
	}

	var clientPubBytes []byte
	for {
		msg, readErr := hr.Next()
		if readErr != nil {
			return nil, readErr
		}
		transcript = append(transcript, msg.Raw...)
		if msg.Type == handshakeTypeClientKeyExchange {
			if len(msg.Body) < 2 {
				return nil, errors.New("dhetest: truncated ClientKeyExchange")
			}
			ycLen := int(binary.BigEndian.Uint16(msg.Body[:2]))
			if 2+ycLen > len(msg.Body) {
				return nil, errors.New("dhetest: invalid ClientKeyExchange length")
			}
			clientPubBytes = msg.Body[2 : 2+ycLen]

			break
		}
	}

	recType, _, ccsBody, err := tlsutil.ReadTLSRecord(conn)
	if err != nil {
		return nil, err
	}
	if recType != tlsutil.RecordTypeChangeCipherSpec || len(ccsBody) != 1 || ccsBody[0] != 0x01 {
		return nil, fmt.Errorf("dhetest: expected ChangeCipherSpec, got type=0x%02x", recType)
	}

	clientPub := new(big.Int).SetBytes(clientPubBytes)
	preMaster := new(big.Int).Exp(clientPub, serverPriv, group2P).Bytes()

	prfSHA384 := dhetls.UsesSHA384PRF(suite)
	masterSecret := make([]byte, 48)
	if ems {
		sessionHash, hashErr := dhetls.TranscriptHash(version, prfSHA384, transcript)
		if hashErr != nil {
			return nil, hashErr
		}
		if err = dhetls.TLSPRF(version, prfSHA384, masterSecret, preMaster, []byte("extended master secret"), sessionHash); err != nil {
			return nil, err
		}
	} else {
		seed := append(append([]byte(nil), ch.Random...), serverRandom...)
		if err = dhetls.TLSPRF(version, prfSHA384, masterSecret, preMaster, []byte("master secret"), seed); err != nil {
			return nil, err
		}
	}

	session, err := dhetls.NewRecordSession(version, suite, masterSecret, ch.Random, serverRandom)
	if err != nil {
		return nil, err
	}

	finRecType, _, finBody, err := tlsutil.ReadTLSRecord(conn)
	if err != nil {
		return nil, err
	}

	if cfg.OnClientFinished != nil {
		if err = cfg.OnClientFinished(conn, session, finRecType, finBody); err != nil {
			return nil, err
		}
	}

	if cfg.StopAfterClientFinRec {
		return &ServerSession{
			Conn:                 conn,
			Version:              version,
			CipherSuite:          suite,
			MasterSecret:         masterSecret,
			ClientRandom:         ch.Random,
			ServerRandom:         serverRandom,
			SecureRenegotiation:  secureReneg,
			ExtendedMasterSecret: ems,
			Session:              session,
		}, nil
	}

	finPT, err := session.DecryptClientRecord(finRecType, finBody)
	if err != nil {
		return nil, err
	}
	clientHash, err := dhetls.TranscriptHash(version, prfSHA384, transcript)
	if err != nil {
		return nil, err
	}
	wantClientVerify := make([]byte, 12)
	if err = dhetls.TLSPRF(version, prfSHA384, wantClientVerify, masterSecret, []byte("client finished"), clientHash); err != nil {
		return nil, err
	}
	if len(finPT) < 16 || finPT[0] != ftls.TypeFinished || !hmac.Equal(finPT[4:16], wantClientVerify) {
		return nil, errors.New("dhetest: client Finished mismatch")
	}

	transcript = append(transcript, finPT...)

	var flight2 []byte
	if ch.TicketSupported && len(cfg.SessionTicket) > 0 {
		nst := buildNewSessionTicketMsg(300, cfg.SessionTicket)
		transcript = append(transcript, nst...)
		nstRec, buildErr := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, nst)
		if buildErr != nil {
			return nil, buildErr
		}
		flight2 = append(flight2, nstRec...)
	}

	ccsRec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, version, []byte{0x01})
	if err != nil {
		return nil, err
	}
	flight2 = append(flight2, ccsRec...)

	serverHash, err := dhetls.TranscriptHash(version, prfSHA384, transcript)
	if err != nil {
		return nil, err
	}
	serverVerify := make([]byte, 12)
	if err = dhetls.TLSPRF(version, prfSHA384, serverVerify, masterSecret, []byte("server finished"), serverHash); err != nil {
		return nil, err
	}
	serverFin := append([]byte{ftls.TypeFinished, 0x00, 0x00, 0x0c}, serverVerify...)
	serverFinRec, err := session.EncryptServerRecord(tlsutil.RecordTypeHandshake, serverFin)
	if err != nil {
		return nil, err
	}
	flight2 = append(flight2, serverFinRec...)

	if _, err = conn.Write(flight2); err != nil {
		return nil, err
	}

	return &ServerSession{
		Conn:                 conn,
		Version:              version,
		CipherSuite:          suite,
		MasterSecret:         masterSecret,
		ClientRandom:         ch.Random,
		ServerRandom:         serverRandom,
		SecureRenegotiation:  secureReneg,
		ExtendedMasterSecret: ems,
		Session:              session,
	}, nil
}

func pickSuite(offered []uint16, preferred uint16, version uint16) uint16 {
	allowed := dhetls.CipherSuitesForVersion(version)
	if preferred != 0 && slices.Contains(offered, preferred) && slices.Contains(allowed, preferred) {
		return preferred
	}
	for _, id := range offered {
		if slices.Contains(allowed, id) {
			return id
		}
	}

	return 0
}

func sendAlert(conn net.Conn, version uint16, level, desc uint8) error {
	rec, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeAlert, version, []byte{level, desc})
	if err != nil {
		return err
	}
	_, err = conn.Write(rec)

	return err
}

func buildCertificateMsg(certDER []byte) []byte {
	listLen := 3 + len(certDER)
	bodyLen := 3 + listLen
	msg := make([]byte, 4+bodyLen)
	msg[0] = ftls.TypeCertificate
	msg[1] = byte(bodyLen >> 16)      // #nosec G115 -- test fixture DER size.
	msg[2] = byte(bodyLen >> 8)       // #nosec G115 -- test fixture DER size.
	msg[3] = byte(bodyLen)            // #nosec G115 -- test fixture DER size.
	msg[4] = byte(listLen >> 16)      // #nosec G115 -- test fixture DER size.
	msg[5] = byte(listLen >> 8)       // #nosec G115 -- test fixture DER size.
	msg[6] = byte(listLen)            // #nosec G115 -- test fixture DER size.
	msg[7] = byte(len(certDER) >> 16) // #nosec G115 -- test fixture DER size.
	msg[8] = byte(len(certDER) >> 8)  // #nosec G115 -- test fixture DER size.
	msg[9] = byte(len(certDER))       // #nosec G115 -- test fixture DER size.
	copy(msg[10:], certDER)

	return msg
}

func buildServerKeyExchangeMsg(p, g, ys []byte) []byte {
	// ServerDHParams followed by a dummy signature payload.
	sig := []byte{0x04, 0x01, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}
	bodyLen := 2 + len(p) + 2 + len(g) + 2 + len(ys) + len(sig)
	msg := make([]byte, 4+bodyLen)
	msg[0] = ftls.TypeServerKeyExchange
	msg[1] = byte(bodyLen >> 16) // #nosec G115 -- test fixture DH params size.
	msg[2] = byte(bodyLen >> 8)  // #nosec G115 -- test fixture DH params size.
	msg[3] = byte(bodyLen)       // #nosec G115 -- test fixture DH params size.

	pos := 4
	for _, field := range [][]byte{p, g, ys} {
		//gosec:disable G115 -- DH params are <= 128 bytes.
		binary.BigEndian.PutUint16(msg[pos:pos+2], uint16(len(field)))
		pos += 2
		pos += copy(msg[pos:], field)
	}
	copy(msg[pos:], sig)

	return msg
}

func buildNewSessionTicketMsg(lifetime uint32, ticket []byte) []byte {
	bodyLen := 6 + len(ticket)
	msg := make([]byte, 4+bodyLen)
	msg[0] = ftls.TypeNewSessionTicket
	msg[1] = byte(bodyLen >> 16) // #nosec G115 -- test ticket size.
	msg[2] = byte(bodyLen >> 8)  // #nosec G115 -- test ticket size.
	msg[3] = byte(bodyLen)       // #nosec G115 -- test ticket size.
	binary.BigEndian.PutUint32(msg[4:8], lifetime)
	//gosec:disable G115 -- test ticket size fits uint16.
	binary.BigEndian.PutUint16(msg[8:10], uint16(len(ticket)))
	copy(msg[10:], ticket)

	return msg
}
