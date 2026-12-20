package ccs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/jsandas/starttls-go/starttls"

	"github.com/jsandas/tls-vuln-checker/internal/result"
	"github.com/jsandas/tls-vuln-checker/internal/tlsutil"
)

/*
CCS Injection vulnerability in OpenSSL (CVE-2014-0224)
OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h
does not properly restrict processing of ChangeCipherSpec messages,
which allows man-in-the-middle attackers to trigger use of a zero
length master key in certain OpenSSL-to-OpenSSL communications, and
consequently hijack sessions or obtain sensitive information, via
a crafted TLS handshake, aka the "CCS Injection" vulnerability.
*/

const (
	defaultCheckTimeout = 5 * time.Second
	ccsReadTimeout      = 1 * time.Second
)

// CCSInjection checks for OpenSSL CCS Injection (CVE-2014-0224).
type CCSInjection struct {
	Vulnerable  string                                                               `json:"vulnerable"`
	DialContext func(ctx context.Context, network, address string) (net.Conn, error) `json:"-"`
	StartTLS    func(ctx context.Context, conn net.Conn, port string) error          `json:"-"`
}

func (ccs *CCSInjection) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if ccs != nil && ccs.DialContext != nil {
		return ccs.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (ccs *CCSInjection) startTLSFunc() func(context.Context, net.Conn, string) error {
	if ccs != nil && ccs.StartTLS != nil {
		return ccs.StartTLS
	}

	return starttls.StartTLS
}

// TLS handshake message types.
const (
	handshakeTypeClientHello     = 1
	handshakeTypeServerHelloDone = 14
)

// TLS alert descriptions.
const (
	alertUnexpectedMessage = 10
)

// Check for CCS Injection vulnerability (CVE-2014-0224).
func (ccs *CCSInjection) Check(host string, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return ccs.CheckContext(ctx, host, port)
}

// CheckContext checks for CCS Injection vulnerability (CVE-2014-0224) using ctx.
func (ccs *CCSInjection) CheckContext(ctx context.Context, host string, port string) error {
	target := net.JoinHostPort(host, port)

	conn, err := ccs.dialFunc()(ctx, "tcp", target)
	if err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	defer conn.Close()

	if err = tlsutil.ApplyContextDeadline(conn, ctx); err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	err = ccs.startTLSFunc()(ctx, conn, port)
	if err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	clientHello := buildClientHello(host)
	if len(clientHello) == 0 {
		ccs.Vulnerable = result.Error

		return errors.New("failed to build ClientHello")
	}

	_, err = conn.Write(clientHello)
	if err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	serverHelloDone := false
	for !serverHelloDone {
		recType, _, body, err := tlsutil.ReadTLSRecord(conn)
		if err != nil {
			if tlsutil.IsConnectionClosed(err) {
				// Server closed before sending ServerHelloDone — unable to probe.
				ccs.Vulnerable = result.NotVulnerable

				return nil
			}

			ccs.Vulnerable = result.Error

			return err
		}

		// If the server sent an alert during the handshake (e.g. protocol_version
		// or handshake_failure because it does not support TLS 1.0), it cannot be
		// exploited by CVE-2014-0224 which requires TLS ≤ 1.1 to be accepted.
		if recType == tlsutil.RecordTypeAlert {
			ccs.Vulnerable = result.NotVulnerable

			return nil
		}

		if recType != tlsutil.RecordTypeHandshake {
			continue
		}

		// Guard against a malformed zero-length handshake record.
		if len(body) == 0 {
			continue
		}

		if body[0] == handshakeTypeServerHelloDone {
			serverHelloDone = true
		}
	}

	// Send first CCS message
	ccsMessage := []byte{tlsutil.RecordTypeChangeCipherSpec, 0x03, 0x01, 0x00, 0x01, 0x01}

	_, err = conn.Write(ccsMessage)
	if err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	if err = tlsutil.ApplyReadDeadline(conn, ctx, ccsReadTimeout); err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	// Read the server's response to the first CCS.
	//
	// Decision logic:
	//   - Any fatal alert (any description) → server actively rejected the CCS → not vulnerable.
	//   - Connection closed → server dropped the connection on bad input → not vulnerable.
	//   - Handshake / CCS / AppData record → server processed the CCS and continued
	//     the handshake → conclusively vulnerable.
	//   - No response (timeout) → server silently accepted CCS #1 and switched to
	//     encrypted mode. A second CCS is sent; ANY response (including a fatal alert
	//     from the now-confused server) confirms the vulnerability.
	//   - Warning-level alert → ambiguous; send a second CCS for confirmation.

	// ccs1TimedOut tracks whether CCS #1 went unanswered. When true, any response
	// to CCS #2 is a vulnerable signature (the server entered encrypted mode).
	ccs1TimedOut := false

	recType, _, body, err := tlsutil.ReadTLSRecord(conn)
	if err == nil {
		if isFatalAlert(recType, body) {
			// Any fatal alert is a definitive rejection.
			ccs.Vulnerable = result.NotVulnerable

			return nil
		}

		if isContinuationRecord(recType) {
			// Server processed the CCS and kept the handshake going.
			ccs.Vulnerable = result.Vulnerable

			return nil
		}

		// Warning-level alert: ambiguous — fall through to second probe.
	} else {
		if tlsutil.IsConnectionClosed(err) {
			// Server closed the connection on bad input — not vulnerable.
			ccs.Vulnerable = result.NotVulnerable

			return nil
		}
		// Deadline exceeded: server accepted CCS #1 silently and switched to
		// encrypted mode. Mark this so the second probe is interpreted correctly.
		ccs1TimedOut = true
	}

	// Reset per-probe read deadline before the second write while preserving ctx's deadline.
	if err = tlsutil.ResetReadDeadline(conn, ctx); err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	// Send a second CCS.
	//   - If ccs1TimedOut: any server response (including a fatal alert triggered
	//     by the server trying to decrypt CCS #2 after switching cipher state)
	//     confirms the vulnerability. A second timeout also confirms it.
	//   - If ccs1 returned a warning: a fatal alert here means eventual rejection
	//     (not vulnerable); continuation or timeout means vulnerable.
	_, err = conn.Write(ccsMessage)
	if err != nil {
		if tlsutil.IsConnectionClosed(err) {
			if ccs1TimedOut {
				// Server entered encrypted mode and then closed — vulnerable.
				ccs.Vulnerable = result.Vulnerable
			} else {
				// Server closed after a warning on CCS #1 — treat as rejection.
				ccs.Vulnerable = result.NotVulnerable
			}
		} else {
			ccs.Vulnerable = result.Vulnerable
		}

		return nil
	}

	if err = tlsutil.ApplyReadDeadline(conn, ctx, ccsReadTimeout); err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	recType, _, body, err = tlsutil.ReadTLSRecord(conn)
	if err != nil {
		if tlsutil.IsConnectionClosed(err) {
			if ccs1TimedOut {
				// Connection closed after silent CCS #1 accept — vulnerable.
				ccs.Vulnerable = result.Vulnerable
			} else {
				// Connection closed after warning on CCS #1 — deferred rejection.
				ccs.Vulnerable = result.NotVulnerable
			}

			return nil
		}

		// Timeout on CCS #2: server accepted both silently — vulnerable.
		ccs.Vulnerable = result.Vulnerable

		return nil
	}

	// Server responded to CCS #2.
	if isFatalAlert(recType, body) {
		if ccs1TimedOut {
			// Fatal alert after a silent CCS #1 means the server entered encrypted
			// mode and is now failing to decrypt CCS #2 — conclusively vulnerable.
			ccs.Vulnerable = result.Vulnerable
		} else {
			// Fatal alert after a warning on CCS #1 — server eventually rejected.
			ccs.Vulnerable = result.NotVulnerable
		}

		return nil
	}

	// Any other response (continuation record or warning) after CCS #2 — vulnerable.
	ccs.Vulnerable = result.Vulnerable

	return nil
}

// isFatalAlert returns true for any fatal-level alert record, regardless of
// the alert description. Any fatal alert is an unambiguous rejection of the
// premature CCS — patched implementations may send unexpected_message (10),
// record_overflow (70), decode_error (50), or other codes.
func isFatalAlert(recType uint8, body []byte) bool {
	return recType == tlsutil.RecordTypeAlert && len(body) >= 2 &&
		body[0] == tlsutil.AlertLevelFatal
}

// isContinuationRecord returns true when the server responded to the premature
// CCS with a record that implies it processed the message and continued the
// handshake state machine — a conclusive sign of vulnerability.
func isContinuationRecord(recType uint8) bool {
	return recType == tlsutil.RecordTypeHandshake ||
		recType == tlsutil.RecordTypeChangeCipherSpec ||
		recType == tlsutil.RecordTypeApplicationData
}

// buildSNIExtension encodes a server_name_list for the given host per RFC 6066 §3.
// The resulting bytes are the extension data payload (type + length header written by caller).
func buildSNIExtension(host string) []byte {
	// Strip port if present (e.g. "example.com:443" → "example.com").
	h, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h
	}

	name := []byte(host)
	nameLen := len(name)
	// server_name_list:
	//   uint16  list_length  = 1 (name_type) + 2 (name_length) + nameLen
	//   uint8   name_type    = 0x00 (host_name)
	//   uint16  name_length
	//   []byte  name
	listLen := 1 + 2 + nameLen
	buf := make([]byte, 2+1+2+nameLen)
	binary.BigEndian.PutUint16(buf[0:], uint16(listLen)) // #nosec G115
	buf[2] = 0x00                                        // name_type: host_name
	binary.BigEndian.PutUint16(buf[3:], uint16(nameLen)) // #nosec G115
	copy(buf[5:], name)

	return buf
}

func buildClientHello(host string) []byte {
	// A simplified but valid ClientHello.
	// The handshake length must match the bytes written in the payload,
	// otherwise many servers reject the message immediately.
	random := make([]byte, 32)

	_, err := rand.Read(random)
	if err != nil {
		return nil
	}

	clientHello := new(bytes.Buffer)
	// Handshake header: type + length placeholder
	clientHello.WriteByte(handshakeTypeClientHello)
	clientHello.Write([]byte{0x00, 0x00, 0x00})

	// Client Version: TLS 1.0 (0x03 0x01).
	//
	// CVE-2014-0224 is a TLS ≤ 1.1 vulnerability. The distinguishing behaviour
	// (a vulnerable server silently accepting an out-of-order CCS vs. a patched
	// server rejecting it with a fatal alert) only manifests reliably when using
	// TLS 1.0 with an RSA key exchange. With TLS 1.2 and ECDHE, both vulnerable
	// and patched OpenSSL reject the premature CCS, making them indistinguishable.
	//
	// Servers that have TLS 1.0 disabled will send a protocol_version or
	// handshake_failure alert during the ServerHelloDone wait; those are handled
	// by the loop above and correctly reported as not vulnerable (a server that
	// does not accept TLS 1.0 cannot be exploited by this CVE).
	clientHello.Write([]byte{0x03, 0x01})

	// Random
	clientHello.Write(random)

	// Session ID
	clientHello.WriteByte(0x00)

	// Cipher Suites: RSA key-exchange only (no DHE/ECDHE).
	// RSA key exchange means no ServerKeyExchange message, so ServerHelloDone
	// immediately follows the Certificate. Vulnerable OpenSSL will silently accept
	// a CCS at this point; patched versions send a fatal alert.
	cipherSuites := []uint16{
		0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x002f, // TLS_RSA_WITH_AES_128_CBC_SHA
		0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
		0x0005, // TLS_RSA_WITH_RC4_128_SHA
	}

	err = binary.Write(clientHello, binary.BigEndian, uint16(len(cipherSuites)*2)) // #nosec G115
	if err != nil {
		return nil
	}

	for _, suite := range cipherSuites {
		err = binary.Write(clientHello, binary.BigEndian, suite)
		if err != nil {
			return nil
		}
	}

	// Compression Methods
	clientHello.WriteByte(0x01) // Length
	clientHello.WriteByte(0x00) // Null compression

	// Extensions
	sniData := buildSNIExtension(host)
	extBuf := new(bytes.Buffer)
	// SNI extension (type 0x0000)
	extBuf.Write([]byte{0x00, 0x00})
	_ = binary.Write(extBuf, binary.BigEndian, uint16(len(sniData))) // #nosec G115
	extBuf.Write(sniData)
	// Secure renegotiation (type 0xff01): one-byte empty extension data
	// with a zero-length renegotiated_connection field.
	extBuf.Write([]byte{0xff, 0x01, 0x00, 0x01, 0x00})
	_ = binary.Write(clientHello, binary.BigEndian, uint16(extBuf.Len())) // #nosec G115
	clientHello.Write(extBuf.Bytes())

	payloadBytes := clientHello.Bytes()
	handshakeLength := len(payloadBytes) - 4
	// high byte of 24-bit handshake length (0 for this small ClientHello)
	payloadBytes[1] = 0
	payloadBytes[2] = byte(uint16(handshakeLength) >> 8) // #nosec G115
	payloadBytes[3] = byte(uint16(handshakeLength))      // #nosec G115

	record, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, 0x0301, payloadBytes)
	if err != nil {
		return nil
	}

	return record
}
