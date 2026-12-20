package tlsprofile

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"slices"
	"syscall"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

const (
	recordTypeAlert     uint8 = 0x15
	recordTypeHandshake uint8 = 0x16

	alertLevelFatal uint8 = 2

	sslv2HeaderLen       = 2
	sslv2RecordHighBit   = 0x8000
	maxSSLv2RecordLength = 0x7fff
)

type tlsAlertError struct {
	Level       uint8
	Description uint8
}

func (e *tlsAlertError) Error() string {
	name, ok := ftls.TLSAlertToName[e.Description]
	if !ok {
		name = "unknown"
	}

	return fmt.Sprintf("tls alert: level=%d description=%s (0x%02x)", e.Level, name, e.Description)
}

type rawHandshakeResult struct {
	Protocol          uint16
	Cipher            uint16
	CompressionMethod uint8
	DHPrimeBits       int
	ServerHello       *ftls.ServerHelloMsg
}

type rawSSLv2Result struct {
	Protocol uint16
	Ciphers  []uint32
}

var dheCipherSuites = []uint16{
	ftls.TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_DES_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_DES_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256,
	ftls.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
	ftls.TLS_DHE_DSS_WITH_RC4_128_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256,
	ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
	ftls.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_SEED_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_SEED_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256,
	ftls.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384,
	ftls.TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256,
	ftls.TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256,
	ftls.TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256,
	ftls.TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256,
	ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD,
	ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

func isDHESuite(suite uint16) bool {
	return slices.Contains(dheCipherSuites, suite)
}

func performRawTLSHandshake(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
	ciphers []uint16,
	compressions []uint8,
) (*rawHandshakeResult, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	record, err := buildRawClientHelloRecord(version, host, ciphers, compressions)
	if err != nil {
		return nil, err
	}

	target := net.JoinHostPort(host, port)
	conn, err := dialContextFunc(probeCtx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	if err = startTLSFunc(probeCtx, conn, port); err != nil {
		return nil, fmt.Errorf("starttls: %w", err)
	}

	if err = applyContextDeadline(conn, probeCtx); err != nil {
		return nil, err
	}

	if _, err = conn.Write(record); err != nil {
		return nil, err
	}

	return readRawHandshakeResponse(conn)
}

func buildRawClientHelloRecord(
	version uint16,
	host string,
	ciphers []uint16,
	compressions []uint8,
) ([]byte, error) {
	if len(ciphers) == 0 {
		if version == ftls.VersionTLS13 {
			ciphers = ftls.DefaultCipherSuitesTLS13
		} else {
			ciphers = simulatorCipherSuitesForVersion(version)
		}
	}

	if len(compressions) == 0 {
		compressions = []uint8{ftls.CompressionNone}
	}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	recordVersion := version
	clientMsg := &ftls.ClientHelloMsg{
		Vers:               version,
		Random:             random,
		SessionId:          []byte{},
		CipherSuites:       ciphers,
		CompressionMethods: compressions,
	}

	switch version {
	case ftls.VersionSSL30:
		// Omit all extensions for strict SSLv3 compatibility.
	case ftls.VersionTLS10, ftls.VersionTLS11:
		clientMsg.ServerName = serverNameFromHost(host)
		clientMsg.SupportedPoints = []uint8{ftls.PointFormatUncompressed}
		clientMsg.SupportedCurves = []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521}
	case ftls.VersionTLS12:
		clientMsg.ServerName = serverNameFromHost(host)
		clientMsg.SupportedPoints = []uint8{ftls.PointFormatUncompressed}
		clientMsg.SupportedCurves = []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521}
		clientMsg.SupportedSignatureAlgorithms = []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		}
	case ftls.VersionTLS13:
		recordVersion = ftls.VersionTLS10
		clientMsg.Vers = ftls.VersionTLS12
		clientMsg.ServerName = serverNameFromHost(host)
		clientMsg.SupportedVersions = []uint16{ftls.VersionTLS13}
		clientMsg.SupportedPoints = []uint8{ftls.PointFormatUncompressed}
		clientMsg.SupportedCurves = []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384}
		clientMsg.SupportedSignatureAlgorithms = []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
		}
	}

	helloBytes, err := clientMsg.MarshalMsg(false)
	if err != nil {
		return nil, fmt.Errorf("marshal clienthello: %w", err)
	}

	return createTLSRecordForVersion(helloBytes, recordVersion)
}

func createTLSRecordForVersion(handshakeMsg []byte, version uint16) ([]byte, error) {
	messageLen := len(handshakeMsg)
	if messageLen > math.MaxUint16 {
		return nil, fmt.Errorf("handshake message too large: %d bytes", messageLen)
	}

	record := make([]byte, 5+messageLen)
	record[0] = recordTypeHandshake
	binary.BigEndian.PutUint16(record[1:3], version)
	binary.BigEndian.PutUint16(record[3:5], uint16(messageLen)) // #nosec G115 -- checked against math.MaxUint16 above.
	copy(record[5:], handshakeMsg)

	return record, nil
}

func readRawHandshakeResponse(conn net.Conn) (*rawHandshakeResult, error) {
	var (
		header       [5]byte
		handshakeBuf []byte
		result       *rawHandshakeResult
	)

	for {
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			if result != nil && isBenignCloseOrTimeout(err) {
				return result, nil
			}

			return nil, err
		}

		recType := header[0]
		length := int(binary.BigEndian.Uint16(header[3:5]))
		payload := make([]byte, length)

		if _, err := io.ReadFull(conn, payload); err != nil {
			if result != nil && isBenignCloseOrTimeout(err) {
				return result, nil
			}

			return nil, err
		}

		if recType == recordTypeAlert {
			if len(payload) == 2 {
				level := payload[0]
				desc := payload[1]
				if level == alertLevelFatal || result == nil {
					return nil, &tlsAlertError{Level: level, Description: desc}
				}

				continue
			}

			if result != nil {
				return result, nil
			}

			return nil, fmt.Errorf("tls alert with malformed payload length %d", len(payload))
		}

		if recType != recordTypeHandshake {
			continue
		}

		handshakeBuf = append(handshakeBuf, payload...)
		for len(handshakeBuf) >= 4 {
			msgType := handshakeBuf[0]
			msgLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
			if 4+msgLen > len(handshakeBuf) {
				break
			}

			msg := handshakeBuf[:4+msgLen]
			msgBody := handshakeBuf[4 : 4+msgLen]
			handshakeBuf = handshakeBuf[4+msgLen:]

			switch msgType {
			case ftls.TypeServerHello:
				sh := &ftls.ServerHelloMsg{}
				if !sh.Unmarshal(msg) {
					return nil, errors.New("failed to unmarshal ServerHello")
				}

				protocol := sh.Vers
				if sh.SupportedVersion != 0 {
					protocol = sh.SupportedVersion
				}

				result = &rawHandshakeResult{
					Protocol:          protocol,
					Cipher:            sh.CipherSuite,
					CompressionMethod: sh.CompressionMethod,
					ServerHello:       sh,
				}

				if !isDHESuite(sh.CipherSuite) {
					return result, nil
				}
			case ftls.TypeServerKeyExchange:
				if result != nil && isDHESuite(result.Cipher) {
					if bits := parseDHPrimeBits(msgBody); bits > 0 {
						result.DHPrimeBits = bits
					}
				}
			case ftls.TypeServerHelloDone:
				if result != nil {
					return result, nil
				}

				return nil, errors.New("received ServerHelloDone before ServerHello")
			}
		}
	}
}

func parseDHPrimeBits(serverKeyExchangeBody []byte) int {
	if len(serverKeyExchangeBody) < 3 {
		return 0
	}

	dhPLen := int(binary.BigEndian.Uint16(serverKeyExchangeBody[:2]))
	if dhPLen == 0 || 2+dhPLen > len(serverKeyExchangeBody) {
		return 0
	}

	prime := new(big.Int).SetBytes(serverKeyExchangeBody[2 : 2+dhPLen])

	return prime.BitLen()
}

func performRawSSLv2Handshake(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
) (*rawSSLv2Result, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	challenge := make([]byte, 16)
	if _, err := rand.Read(challenge); err != nil {
		return nil, err
	}

	msg := &ftls.SSLv2ClientHelloMsg{
		Vers:         ftls.VersionSSL20,
		CipherSuites: ftls.DefaultSSLv2CipherSuites,
		Challenge:    challenge,
	}

	helloBytes, err := msg.Marshal()
	if err != nil {
		return nil, fmt.Errorf("failed to marshal SSLv2 ClientHello: %w", err)
	}

	if len(helloBytes) == 0 || len(helloBytes) > maxSSLv2RecordLength {
		return nil, fmt.Errorf("invalid SSLv2 ClientHello length: %d", len(helloBytes))
	}

	record := make([]byte, sslv2HeaderLen+len(helloBytes))
	binary.BigEndian.PutUint16(record[:sslv2HeaderLen], sslv2RecordHighBit|uint16(len(helloBytes))) // #nosec G115 -- checked against maxSSLv2RecordLength.
	copy(record[sslv2HeaderLen:], helloBytes)

	target := net.JoinHostPort(host, port)
	conn, err := dialContextFunc(probeCtx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	if err = startTLSFunc(probeCtx, conn, port); err != nil {
		return nil, fmt.Errorf("starttls: %w", err)
	}

	if err = applyContextDeadline(conn, probeCtx); err != nil {
		return nil, err
	}

	if _, err = conn.Write(record); err != nil {
		return nil, err
	}

	return readRawSSLv2Response(conn)
}

func readRawSSLv2Response(conn net.Conn) (*rawSSLv2Result, error) {
	var header [sslv2HeaderLen]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, fmt.Errorf("failed to read SSLv2 record header: %w", err)
	}

	if header[0]&0x80 == 0 {
		if header[0] == recordTypeAlert && header[1] == 0x03 {
			tail := make([]byte, 5)
			if _, err := io.ReadFull(conn, tail); err == nil {
				recLen := binary.BigEndian.Uint16(tail[1:3])
				if recLen == 2 {
					return nil, &tlsAlertError{Level: tail[3], Description: tail[4]}
				}
			}

			return nil, errors.New("tls alert received instead of SSLv2 ServerHello")
		}

		return nil, fmt.Errorf("invalid SSLv2 record header: 0x%02x", header[0])
	}

	recordLen := int(binary.BigEndian.Uint16(header[:]) &^ sslv2RecordHighBit)
	if recordLen == 0 {
		return nil, errors.New("invalid SSLv2 record length: 0")
	}

	payload := make([]byte, recordLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, fmt.Errorf("failed to read SSLv2 record body: %w", err)
	}

	sh := &ftls.SSLv2ServerHelloMsg{}
	if err := sh.Unmarshal(payload); err != nil {
		return nil, err
	}

	if sh.SessionIDHit != 0 {
		return nil, errors.New("unexpected SSLv2 session-id hit")
	}

	if len(sh.CipherSuites) == 0 {
		return nil, errors.New("SSLv2 ServerHello returned no cipher suites")
	}

	return &rawSSLv2Result{
		Protocol: sh.Vers,
		Ciphers:  append([]uint32(nil), sh.CipherSuites...),
	}, nil
}

func applyContextDeadline(conn net.Conn, ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetDeadline(deadline)
	}

	return nil
}

func isProtocolResponseError(err error) bool {
	if err == nil {
		return false
	}

	var tlsAlert tls.AlertError
	if errors.As(err, &tlsAlert) {
		return true
	}

	var rawAlert *tlsAlertError
	if errors.As(err, &rawAlert) {
		return true
	}

	var sslv2Err *ftls.SSLv2Error

	return errors.As(err, &sslv2Err)
}

func isBenignCloseOrTimeout(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}

	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return true
	}

	return isTimeoutError(err)
}

func isTimeoutError(err error) bool {
	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}
