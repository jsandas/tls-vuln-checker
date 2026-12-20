package poodleactive

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"
)

const (
	defaultProbeTimeout = 5 * time.Second
	readProbeTimeout    = 1 * time.Second
)

// dialContextFunc and startTLSFunc are package-level so they can be replaced in tests.
var dialContextFunc = (&net.Dialer{}).DialContext
var startTLSFunc = starttls.StartTLS

type mutationKind int

const (
	mutateMACArea mutationKind = iota
	mutatePaddingArea
)

// Behavior captures one malformed-record probe response pattern.
type Behavior struct {
	RecordType       uint8
	AlertLevel       uint8
	AlertDescription uint8
	ConnectionClosed bool
	TimedOut         bool
}

// CheckPaddingOracle probes for POODLE-family oracle behavior.
func CheckPaddingOracle(host, port string) (bool, error) {
	first, err := runMalformedRecordProbe(host, port, mutateMACArea)
	if err != nil {
		return false, err
	}

	second, err := runMalformedRecordProbe(host, port, mutatePaddingArea)
	if err != nil {
		return false, err
	}

	return behaviorSignature(first) != behaviorSignature(second), nil
}

func runMalformedRecordProbe(host, port string, mutation mutationKind) (Behavior, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultProbeTimeout)
	defer cancel()

	target := net.JoinHostPort(host, port)

	rawConn, err := dialContextFunc(ctx, "tcp", target)
	if err != nil {
		return Behavior{}, err
	}
	defer rawConn.Close()

	err = startTLSFunc(ctx, rawConn, port)
	if err != nil {
		return Behavior{}, err
	}

	recorder := &recordingConn{Conn: rawConn}

	cfg := &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify are intentionally used in this project
		InsecureSkipVerify: true,
		MinVersion:         ftls.VersionTLS10,
		MaxVersion:         ftls.VersionTLS12,
		ServerName:         serverNameFromHost(host),
		CipherSuites: []uint16{
			ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
			ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
			ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
	}

	tlsConn := tls.Client(recorder, cfg)
	defer tlsConn.Close()

	err = tlsConn.HandshakeContext(ctx)
	if err != nil {
		return Behavior{}, err
	}

	err = tlsConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return Behavior{}, err
	}

	_, err = tlsConn.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	if err != nil {
		return Behavior{}, err
	}

	record, err := extractLastApplicationDataRecord(recorder.written)
	if err != nil {
		return Behavior{}, err
	}

	mutated, err := mutateRecord(record, mutation)
	if err != nil {
		return Behavior{}, err
	}

	err = rawConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return Behavior{}, err
	}

	_, err = rawConn.Write(mutated)
	if err != nil {
		return Behavior{}, err
	}

	err = rawConn.SetReadDeadline(time.Now().Add(readProbeTimeout))
	if err != nil {
		return Behavior{}, err
	}

	return readServerBehavior(rawConn)
}

func readServerBehavior(conn net.Conn) (Behavior, error) {
	var behavior Behavior

	header := make([]byte, 5)
	_, err := io.ReadFull(conn, header)
	if err != nil {
		if isTimeoutError(err) {
			behavior.TimedOut = true

			return behavior, nil
		}

		if errors.Is(err, io.EOF) {
			behavior.ConnectionClosed = true

			return behavior, nil
		}

		return Behavior{}, err
	}

	behavior.RecordType = header[0]
	length := int(binary.BigEndian.Uint16(header[3:5]))
	body := make([]byte, length)

	_, err = io.ReadFull(conn, body)
	if err != nil {
		if errors.Is(err, io.EOF) {
			behavior.ConnectionClosed = true

			return behavior, nil
		}

		return Behavior{}, err
	}

	if behavior.RecordType == 0x15 && len(body) >= 2 {
		behavior.AlertLevel = body[0]
		behavior.AlertDescription = body[1]
	}

	return behavior, nil
}

func extractLastApplicationDataRecord(data []byte) ([]byte, error) {
	var last []byte
	i := 0

	for i+5 <= len(data) {
		length := int(binary.BigEndian.Uint16(data[i+3 : i+5]))
		if i+5+length > len(data) {
			break
		}

		if data[i] == 0x17 {
			last = append([]byte(nil), data[i:i+5+length]...)
		}

		i += 5 + length
	}

	if len(last) == 0 {
		return nil, errors.New("no application data record captured")
	}

	return last, nil
}

func mutateRecord(record []byte, mutation mutationKind) ([]byte, error) {
	if len(record) < 6 {
		return nil, errors.New("record too short")
	}

	length := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) != length+5 {
		return nil, errors.New("invalid tls record length")
	}

	if length < 2 {
		return nil, errors.New("record payload too small")
	}

	mutated := append([]byte(nil), record...)
	start := 5
	end := len(mutated) - 1

	switch mutation {
	case mutateMACArea:
		mutated[start] ^= 0x01
	case mutatePaddingArea:
		mutated[end] ^= 0x01
	default:
		return nil, errors.New("unknown mutation")
	}

	return mutated, nil
}

func behaviorSignature(b Behavior) string {
	if b.TimedOut {
		return "timeout"
	}

	if b.ConnectionClosed {
		return "closed"
	}

	return strconv.Itoa(int(b.RecordType)) + ":" +
		strconv.Itoa(int(b.AlertLevel)) + ":" +
		strconv.Itoa(int(b.AlertDescription))
}

func isTimeoutError(err error) bool {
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

type recordingConn struct {
	net.Conn
	written []byte
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.written = append(c.written, p...)

	n, err := c.Conn.Write(p)
	if err != nil {
		return n, fmt.Errorf("write failed: %w", err)
	}

	return n, nil
}
