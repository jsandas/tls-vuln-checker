package tlsprofile

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

func probeCompressionSupport(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
) (bool, error) {
	if version == ftls.VersionSSL20 || version > tls.VersionTLS12 {
		return false, nil
	}

	clientHello, err := buildCompressionClientHello(version, host)
	if err != nil {
		return false, err
	}

	resp, err := sendClientHello(ctx, timeout, host, port, clientHello)
	if err != nil {
		return false, err
	}

	serverHelloBytes, err := extractServerHello(resp)
	if err != nil {
		return false, err
	}

	serverHello := &ftls.ServerHelloMsg{}
	if !serverHello.Unmarshal(serverHelloBytes) {
		return false, errors.New("failed to unmarshal ServerHello")
	}

	return serverHello.CompressionMethod != ftls.CompressionNone, nil
}

func buildCompressionClientHello(version uint16, host string) ([]byte, error) {
	clientMsg := &ftls.ClientHelloMsg{
		Vers:               version,
		Random:             compressionProbeRandom,
		SessionId:          []byte{},
		ServerName:         serverNameFromHost(host),
		CipherSuites:       simulatorCipherSuitesForVersion(version),
		CompressionMethods: []uint8{ftls.CompressionNone, 0x01}, // change 0x01 to ftls.CompressionDeflate once defined in ftls package
		SupportedPoints:    []uint8{ftls.PointFormatUncompressed},
		SupportedCurves:    []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521},
		SupportedSignatureAlgorithms: []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		},
		AlpnProtocols: []string{"http/1.1"},
	}

	helloBytes, err := clientMsg.MarshalMsg(false)
	if err != nil {
		return nil, fmt.Errorf("marshal clienthello: %w", err)
	}

	return createTLSRecord(helloBytes)
}

func createTLSRecord(handshakeMsg []byte) ([]byte, error) {
	messageLen := len(handshakeMsg)
	if messageLen > 65535 {
		return nil, fmt.Errorf("handshake message too large: %d bytes", messageLen)
	}

	record := make([]byte, 5+messageLen)
	record[0] = 0x16
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(messageLen))
	copy(record[5:], handshakeMsg)

	return record, nil
}

func sendClientHello(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	clientHello []byte,
) ([]byte, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(host, port)

	conn, err := dialContextFunc(probeCtx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	err = startTLSFunc(probeCtx, conn, port)
	if err != nil {
		return nil, fmt.Errorf("starttls: %w", err)
	}

	err = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return nil, err
	}

	_, err = conn.Write(clientHello)
	if err != nil {
		return nil, err
	}

	err = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		return nil, err
	}

	resp := make([]byte, 0, 4096)
	buf := make([]byte, 4096)

	for {
		n, readErr := conn.Read(buf)
		if n > 0 {
			resp = append(resp, buf[:n]...)
		}

		if readErr != nil {
			if len(resp) > 0 && (errors.Is(readErr, io.EOF) || isTimeoutError(readErr)) {
				return resp, nil
			}

			return nil, readErr
		}
	}
}

func extractServerHello(data []byte) ([]byte, error) {
	i := 0
	for i+5 <= len(data) {
		contentType := data[i]
		length := int(binary.BigEndian.Uint16(data[i+3 : i+5]))
		if i+5+length > len(data) {
			break
		}

		recordPayload := data[i+5 : i+5+length]
		if contentType == 0x15 {
			if len(recordPayload) == 2 {
				return nil, fmt.Errorf("tls alert: level=%d description=%d", recordPayload[0], recordPayload[1])
			}

			return nil, fmt.Errorf("tls alert with malformed payload length %d", len(recordPayload))
		}

		if contentType == 0x16 {
			j := 0
			for j+4 <= len(recordPayload) {
				handshakeType := recordPayload[j]
				handshakeLenUint := uint32(recordPayload[j+1])<<16 |
					uint32(recordPayload[j+2])<<8 | uint32(recordPayload[j+3])
				if handshakeLenUint > (1<<31 - 1) {
					break
				}

				handshakeLen := int(handshakeLenUint)
				if handshakeLen < 0 || j+4+handshakeLen > len(recordPayload) {
					break
				}

				handshakeMessage := recordPayload[j : j+4+handshakeLen]
				if handshakeType == ftls.TypeServerHello {
					return handshakeMessage, nil
				}

				j += 4 + handshakeLen
			}
		}

		i += 5 + length
	}

	return nil, errors.New("no ServerHello found in response")
}

func isTimeoutError(err error) bool {
	var netErr net.Error

	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}

	return false
}

var compressionProbeRandom = []byte{
	0x42, 0x1b, 0x5d, 0x33, 0x98, 0x7f, 0xa2, 0x0c,
	0x19, 0xe7, 0x66, 0x54, 0x2d, 0x90, 0xbe, 0x11,
	0x2f, 0x73, 0x84, 0xcd, 0x58, 0x6a, 0xb1, 0x09,
	0xdd, 0x37, 0x4c, 0xf0, 0x0e, 0x95, 0xaa, 0x61,
}
