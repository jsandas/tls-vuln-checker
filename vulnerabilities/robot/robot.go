package robot

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/jsandas/starttls-go/starttls"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

const (
	recordTypeAlert     = 0x15
	recordTypeHandshake = 0x16
)

const (
	handshakeTypeCertificate    = 0x0B
	handshakeTypeClientKeyExchg = 0x10
	handshakeTypeServerDone     = 0x0E
)

const probeTimeout = 5 * time.Second

// startTLSFunc and probeSignatureFunc are package-level for deterministic tests.
var startTLSFunc = starttls.StartTLS
var probeSignatureFunc = probeSignature

// ROBOT checks for Bleichenbacher oracle-style response differences.
type ROBOT struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when valid vs invalid RSA-encrypted pre-master
// probes produce different immediate server behaviors.
func (r *ROBOT) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	validSig, err := probeSignatureFunc(ctx, host, port, true)
	if err != nil {
		r.Vulnerable = testFailed

		return err
	}

	invalidSig, err := probeSignatureFunc(ctx, host, port, false)
	if err != nil {
		r.Vulnerable = testFailed

		return err
	}

	if validSig != invalidSig {
		r.Vulnerable = vulnerable
	} else {
		r.Vulnerable = notVulnerable
	}

	return nil
}

func probeSignature(ctx context.Context, host, port string, valid bool) (string, error) {
	conn, certMsg, err := openAndReadServerHandshake(ctx, host, port)
	if err != nil {
		return "", err
	}

	defer conn.Close()

	pub, err := extractRSAPublicKey(certMsg)
	if err != nil {
		return "", err
	}

	clientKeyExchange, err := buildClientKeyExchange(pub, valid)
	if err != nil {
		return "", err
	}

	err = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return "", err
	}

	_, err = conn.Write(clientKeyExchange)
	if err != nil {
		return "", err
	}

	err = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
	if err != nil {
		return "", err
	}

	return readBehaviorSignature(conn)
}

func openAndReadServerHandshake(ctx context.Context, host, port string) (net.Conn, []byte, error) {
	target := net.JoinHostPort(host, port)
	dialer := &net.Dialer{}

	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, nil, err
	}

	err = startTLSFunc(ctx, conn, port)
	if err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	clientHello := buildClientHello(host)
	err = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	_, err = conn.Write(clientHello)
	if err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	certMsg, err := waitForCertificateAndServerDone(conn)
	if err != nil {
		_ = conn.Close()

		return nil, nil, err
	}

	return conn, certMsg, nil
}

func waitForCertificateAndServerDone(conn net.Conn) ([]byte, error) {
	var certMsg []byte
	serverDone := false

	for !serverDone {
		err := conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if err != nil {
			return nil, err
		}

		recordType, body, err := readTLSRecord(conn)
		if err != nil {
			return nil, err
		}

		if recordType == recordTypeAlert {
			return nil, errors.New("received alert before server hello done")
		}

		if recordType != recordTypeHandshake {
			continue
		}

		for i := 0; i+4 <= len(body); {
			msgType := body[i]
			msgLen := int(body[i+1])<<16 | int(body[i+2])<<8 | int(body[i+3])
			if i+4+msgLen > len(body) {
				break
			}

			msg := body[i : i+4+msgLen]
			switch msgType {
			case handshakeTypeCertificate:
				certMsg = append([]byte(nil), msg...)
			case handshakeTypeServerDone:
				serverDone = true
			}

			i += 4 + msgLen
		}
	}

	if len(certMsg) == 0 {
		return nil, errors.New("certificate message not received")
	}

	return certMsg, nil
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
	if len(body) < 3 {
		return nil, errors.New("certificate list missing")
	}

	listLen := int(body[0])<<16 | int(body[1])<<8 | int(body[2])
	if 3+listLen > len(body) || listLen < 3 {
		return nil, errors.New("certificate list invalid")
	}

	firstLen := int(body[3])<<16 | int(body[4])<<8 | int(body[5])
	if 6+firstLen > len(body) || firstLen == 0 {
		return nil, errors.New("first certificate invalid")
	}

	certDER := body[6 : 6+firstLen]
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("server certificate key is not RSA")
	}

	return pub, nil
}

func buildClientKeyExchange(pub *rsa.PublicKey, valid bool) ([]byte, error) {
	var encrypted []byte

	if valid {
		premaster := make([]byte, 48)
		premaster[0] = 0x03
		premaster[1] = 0x03
		_, err := rand.Read(premaster[2:])
		if err != nil {
			return nil, err
		}

		c, err := rsa.EncryptPKCS1v15(rand.Reader, pub, premaster) //nolint:staticcheck // SA1019 rsa.EncryptPKCS1v15 is deprecated but used intentionally
		if err != nil {
			return nil, err
		}

		encrypted = c
	} else {
		encrypted = make([]byte, pub.Size())
		_, err := rand.Read(encrypted)
		if err != nil {
			return nil, err
		}
	}

	body := make([]byte, 2+len(encrypted))
	binary.BigEndian.PutUint16(body[:2], uint16(len(encrypted))) // #nosec G115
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

	record := make([]byte, 5+len(handshake))
	record[0] = recordTypeHandshake
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(len(handshake))) // #nosec G115
	copy(record[5:], handshake)

	return record, nil
}

func buildClientHello(host string) []byte {
	cfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS10,
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,  //nolint:gosec // G402 Bad Cipher Suites are intentionally used in this project
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,  //nolint:gosec // G402 Bad Cipher Suites are intentionally used in this project
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, //nolint:gosec // G402 Bad Cipher Suites are intentionally used in this project
		},
	}

	random := make([]byte, 32)
	_, _ = rand.Read(random)

	hello := make([]byte, 0, 256)
	hello = append(hello, 0x01, 0x00, 0x00, 0x00)
	hello = append(hello, 0x03, 0x03)
	hello = append(hello, random...)
	hello = append(hello, 0x00)
	hello = append(hello, 0x00, 0x06)
	for _, s := range cfg.CipherSuites {
		hello = binary.BigEndian.AppendUint16(hello, s)
	}
	hello = append(hello, 0x01, 0x00)

	length := len(hello) - 4
	if length < 0 || length > 0xffffff {
		panic(fmt.Sprintf("client hello too large: %d bytes", length))
	}

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(length))
	copy(hello[1:4], lenBuf[1:4])

	record := make([]byte, 5+len(hello))
	record[0] = recordTypeHandshake
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(len(hello))) // #nosec G115
	copy(record[5:], hello)

	return record
}

func readTLSRecord(r io.Reader) (uint8, []byte, error) {
	header := make([]byte, 5)
	_, err := io.ReadFull(r, header)
	if err != nil {
		return 0, nil, err
	}

	length := int(binary.BigEndian.Uint16(header[3:5]))
	body := make([]byte, length)

	_, err = io.ReadFull(r, body)
	if err != nil {
		return 0, nil, err
	}

	return header[0], body, nil
}

func readBehaviorSignature(conn net.Conn) (string, error) {
	recordType, body, err := readTLSRecord(conn)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return "closed", nil
		}

		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return "timeout", nil
		}

		return "", err
	}

	if recordType == recordTypeAlert && len(body) >= 2 {
		return fmt.Sprintf("alert:%d:%d", body[0], body[1]), nil
	}

	return fmt.Sprintf("record:%d", recordType), nil
}
