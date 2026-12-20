package clientreneg

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

const (
	handshakeTypeServerHello = 0x02
	recordTypeAlert          = 0x15
)

// dialContextFunc, startTLSFunc, and probeFunc are package-level for deterministic tests.
var dialContextFunc = (&net.Dialer{}).DialContext
var startTLSFunc = starttls.StartTLS
var probeFunc = probeRenegotiation

// ClientInitiatedRenegotiation checks if a server appears to accept a second
// ClientHello on the same connection.
type ClientInitiatedRenegotiation struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when a second ClientHello receives ServerHello
// response on the same connection.
func (c *ClientInitiatedRenegotiation) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ok, err := probeFunc(ctx, host, port)
	if err != nil {
		c.Vulnerable = testFailed

		return err
	}

	if ok {
		c.Vulnerable = vulnerable
	} else {
		c.Vulnerable = notVulnerable
	}

	return nil
}

func probeRenegotiation(ctx context.Context, host, port string) (bool, error) {
	target := net.JoinHostPort(host, port)
	conn, err := dialContextFunc(ctx, "tcp", target)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	err = startTLSFunc(ctx, conn, port)
	if err != nil {
		return false, err
	}

	firstHello, err := buildClientHello(host)
	if err != nil {
		return false, err
	}

	secondHello, err := buildClientHello(host)
	if err != nil {
		return false, err
	}

	err = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return false, err
	}

	_, err = conn.Write(firstHello)
	if err != nil {
		return false, err
	}

	firstResp, err := readResponse(conn)
	if err != nil {
		return false, err
	}

	if !containsServerHello(firstResp) {
		return false, nil
	}

	_, err = conn.Write(secondHello)
	if err != nil {
		return false, nil
	}

	secondResp, err := readResponse(conn)
	if err != nil {
		return false, nil
	}

	if containsAlert(secondResp) {
		return false, nil
	}

	return containsServerHello(secondResp), nil
}

func buildClientHello(host string) ([]byte, error) {
	msg := &ftls.ClientHelloMsg{
		Vers:               ftls.VersionTLS12,
		Random:             fixedRandom,
		SessionId:          []byte{},
		ServerName:         serverNameFromHost(host),
		CipherSuites:       []uint16{ftls.TLS_RSA_WITH_AES_128_CBC_SHA, ftls.TLS_RSA_WITH_AES_256_CBC_SHA, ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
		CompressionMethods: []uint8{ftls.CompressionNone},
		SupportedPoints:    []uint8{ftls.PointFormatUncompressed},
		SupportedCurves:    []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384},
		SupportedSignatureAlgorithms: []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
		},
	}

	hello, err := msg.MarshalMsg(false)
	if err != nil {
		return nil, err
	}

	helloLen := len(hello)
	if helloLen > math.MaxUint16 {
		return nil, fmt.Errorf("client hello too large: %d bytes", helloLen)
	}

	record := make([]byte, 5+helloLen)
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(helloLen))
	copy(record[5:], hello)

	return record, nil
}

func readResponse(conn net.Conn) ([]byte, error) {
	err := conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		if isTimeout(err) {
			return nil, errors.New("timeout")
		}

		return nil, err
	}

	return append([]byte(nil), buf[:n]...), nil
}

func containsServerHello(data []byte) bool {
	i := 0
	for i+5 <= len(data) {
		recordType := data[i]
		length := int(data[i+3])<<8 | int(data[i+4])
		if i+5+length > len(data) {
			break
		}

		payload := data[i+5 : i+5+length]
		if recordType == 0x16 && len(payload) >= 1 && payload[0] == handshakeTypeServerHello {
			return true
		}

		i += 5 + length
	}

	return false
}

func containsAlert(data []byte) bool {
	i := 0
	for i+5 <= len(data) {
		recordType := data[i]
		length := int(data[i+3])<<8 | int(data[i+4])
		if i+5+length > len(data) {
			break
		}

		if recordType == recordTypeAlert {
			return true
		}

		i += 5 + length
	}

	return false
}

func isTimeout(err error) bool {
	var netErr net.Error

	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}

	return false
}

func serverNameFromHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}

	return host
}

var fixedRandom = []byte{
	0x6a, 0x5d, 0x41, 0x1e, 0xb3, 0x8c, 0x20, 0x97,
	0xff, 0x11, 0x4a, 0x73, 0xc0, 0x29, 0x5e, 0xaa,
	0x88, 0x1f, 0x64, 0xd2, 0x3c, 0x70, 0x05, 0x9b,
	0x4e, 0xbb, 0x12, 0x98, 0x2d, 0xf3, 0x67, 0x0c,
}
