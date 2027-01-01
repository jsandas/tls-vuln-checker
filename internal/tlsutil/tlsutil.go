package tlsutil

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jsandas/starttls-go/starttls"
)

// TLS record types, alert levels, and extension constants shared across vulnerability probes.
const (
	RecordTypeChangeCipherSpec uint8 = 0x14
	RecordTypeAlert            uint8 = 0x15
	RecordTypeHandshake        uint8 = 0x16
	RecordTypeApplicationData  uint8 = 0x17
	RecordTypeHeartbeat        uint8 = 0x18

	AlertLevelWarning uint8 = 1
	AlertLevelFatal   uint8 = 2

	ExtensionHeartbeat uint16 = 0x000f

	HeartbeatModePeerAllowedToSend    uint8 = 1
	HeartbeatModePeerNotAllowedToSend uint8 = 2
	HeartbeatMessageRequest           uint8 = 1
	HeartbeatMessageResponse          uint8 = 2

	handshakeTypeClientHello uint8 = 0x01
	handshakeTypeServerHello uint8 = 0x02
	maxHandshakeMessageLen         = 1 << 20

	// maxHandshakeLen is the largest value representable in the 3-byte handshake length field.
	maxHandshakeLen = 0x00ffffff
	// helloVersionRandomLen is the ClientHello/ServerHello legacy_version (2) + random (32) length.
	helloVersionRandomLen  = 34
	maxNonHandshakeRecords = 32
)

// ServerNameFromHost returns host for SNI, or an empty string when host is an IP literal.
func ServerNameFromHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}

	return host
}

// IsTimeoutError reports whether err is a net.Error indicating a timeout.
func IsTimeoutError(err error) bool {
	var netErr net.Error

	return errors.As(err, &netErr) && netErr.Timeout()
}

// IsConnectionClosed reports whether err indicates the peer closed or reset the connection.
func IsConnectionClosed(err error) bool {
	if err == nil {
		return false
	}

	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) {
		return true
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.EPIPE) || errors.Is(opErr.Err, syscall.ECONNRESET) {
			return true
		}
	}

	return false
}

// IsClosedOrTimeout reports whether err indicates either a closed connection or a network timeout.
func IsClosedOrTimeout(err error) bool {
	return IsConnectionClosed(err) || IsTimeoutError(err)
}

// IsTLSAlert reports whether err represents a TLS alert returned by crypto/tls
// (either a local AlertError or a remote alert wrapped in *net.OpError).
func IsTLSAlert(err error) bool {
	if err == nil {
		return false
	}

	var alertErr *AlertError
	if errors.As(err, &alertErr) {
		return true
	}

	var tlsAlert tls.AlertError
	if errors.As(err, &tlsAlert) {
		return true
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "remote error" && opErr.Err != nil {
		if strings.HasPrefix(opErr.Err.Error(), "tls: ") {
			return true
		}
	}

	return strings.Contains(err.Error(), "remote error: tls: ")
}

func clampedDeadline(ctx context.Context, fallback time.Duration) time.Time {
	deadline := time.Now().Add(fallback)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		return ctxDeadline
	}

	return deadline
}

// ApplyContextDeadline sets conn's deadline to ctx's deadline when present.
func ApplyContextDeadline(ctx context.Context, conn net.Conn) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetDeadline(deadline)
	}

	return nil
}

// ResetReadDeadline clears conn's per-operation read deadline, preserving ctx's deadline if set.
func ResetReadDeadline(ctx context.Context, conn net.Conn) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetReadDeadline(deadline)
	}

	return conn.SetReadDeadline(time.Time{})
}

// ApplyDeadline sets conn's read/write deadline to the earlier of now+fallback and ctx.Deadline().
func ApplyDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) error {
	return conn.SetDeadline(clampedDeadline(ctx, fallback))
}

// ApplyReadDeadline sets conn's read deadline to the earlier of now+fallback and ctx.Deadline().
func ApplyReadDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) error {
	return conn.SetReadDeadline(clampedDeadline(ctx, fallback))
}

// ApplyWriteDeadline sets conn's write deadline to the earlier of now+fallback and ctx.Deadline().
func ApplyWriteDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) error {
	return conn.SetWriteDeadline(clampedDeadline(ctx, fallback))
}

// ReadTLSRecord reads a single framed TLS record from r.
func ReadTLSRecord(r io.Reader) (uint8, uint16, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, 0, nil, err
	}

	recType := header[0]
	version := binary.BigEndian.Uint16(header[1:3])
	length := int(binary.BigEndian.Uint16(header[3:5]))
	body := make([]byte, length)

	if _, err := io.ReadFull(r, body); err != nil {
		return 0, 0, nil, err
	}

	return recType, version, body, nil
}

// BuildTLSRecord wraps payload in a 5-byte TLS record header.
func BuildTLSRecord(recordType uint8, version uint16, payload []byte) ([]byte, error) {
	payloadLen := len(payload)
	if payloadLen > math.MaxUint16 {
		return nil, fmt.Errorf("tls record payload too large: %d bytes", payloadLen)
	}

	record := make([]byte, 5+payloadLen)
	record[0] = recordType
	binary.BigEndian.PutUint16(record[1:3], version)
	binary.BigEndian.PutUint16(record[3:5], uint16(payloadLen)) // #nosec G115 -- checked against math.MaxUint16 above.
	copy(record[5:], payload)

	return record, nil
}

// DialAndStartTLS dials host:port, applies ctx's deadline, runs STARTTLS, and
// re-applies ctx's deadline in case the STARTTLS implementation modified it.
// Nil dial or startTLS functions fall back to production defaults.
func DialAndStartTLS(
	ctx context.Context,
	dial func(ctx context.Context, network, address string) (net.Conn, error),
	startTLS func(ctx context.Context, conn net.Conn, port string) error,
	host, port string,
) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}

	if startTLS == nil {
		startTLS = starttls.StartTLS
	}

	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}

	if err = ApplyContextDeadline(ctx, conn); err != nil {
		_ = conn.Close()

		return nil, err
	}

	if err = startTLS(ctx, conn, port); err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("starttls: %w", err)
	}

	if err = ApplyContextDeadline(ctx, conn); err != nil {
		_ = conn.Close()

		return nil, err
	}

	return conn, nil
}

// HandshakeMessage holds a single reassembled TLS handshake message.
type HandshakeMessage struct {
	Type    uint8
	Raw     []byte // 4-byte handshake header + body
	Body    []byte // Raw[4:]
	Version uint16 // TLS record version of the record that completed this message
}

// AlertError represents a TLS alert record encountered while reading handshake messages.
type AlertError struct {
	Level       uint8
	Description uint8
	Malformed   bool
	PayloadLen  int
}

// Error returns a human-readable description of the TLS alert.
func (e *AlertError) Error() string {
	if e.Malformed {
		return fmt.Sprintf("tls alert with malformed payload length %d", e.PayloadLen)
	}

	return fmt.Sprintf("tls alert: level=%d description=0x%02x", e.Level, e.Description)
}

// HandshakeReader reads TLS records strictly via ReadTLSRecord and yields
// reassembled handshake messages without over-reading past record boundaries.
type HandshakeReader struct {
	r           io.Reader
	buf         []byte
	lastVersion uint16
}

// NewHandshakeReader returns a HandshakeReader backed by r.
func NewHandshakeReader(r io.Reader) *HandshakeReader {
	return &HandshakeReader{r: r}
}

// Next returns the next complete TLS handshake message, handling both messages
// coalesced into a single record and messages fragmented across multiple records.
func (hr *HandshakeReader) Next() (*HandshakeMessage, error) {
	skipped := 0

	for {
		if len(hr.buf) >= 4 {
			msgLen := int(hr.buf[1])<<16 | int(hr.buf[2])<<8 | int(hr.buf[3])
			if msgLen > maxHandshakeMessageLen {
				return nil, fmt.Errorf("tls handshake message too large: %d bytes", msgLen)
			}

			totalLen := 4 + msgLen
			if totalLen <= len(hr.buf) {
				raw := append([]byte(nil), hr.buf[:totalLen]...)
				hr.buf = hr.buf[totalLen:]
				if len(hr.buf) == 0 {
					hr.buf = nil
				}

				return &HandshakeMessage{
					Type:    raw[0],
					Raw:     raw,
					Body:    raw[4:],
					Version: hr.lastVersion,
				}, nil
			}
		}

		recType, recVersion, payload, err := ReadTLSRecord(hr.r)
		if err != nil {
			return nil, err
		}

		if recType == RecordTypeAlert {
			if len(payload) == 2 {
				return nil, &AlertError{
					Level:       payload[0],
					Description: payload[1],
					PayloadLen:  2,
				}
			}

			return nil, &AlertError{
				Malformed:  true,
				PayloadLen: len(payload),
			}
		}

		if recType != RecordTypeHandshake || len(payload) == 0 {
			skipped++
			if skipped >= maxNonHandshakeRecords {
				return nil, fmt.Errorf("exceeded %d consecutive non-handshake or empty TLS records", maxNonHandshakeRecords)
			}

			continue
		}

		hr.buf = append(hr.buf, payload...)
		hr.lastVersion = recVersion
		skipped = 0
	}
}

// ExtractLeafCertificate parses the first X.509 certificate from a raw TLS
// Certificate handshake message body (without the 4-byte handshake header).
func ExtractLeafCertificate(certMsgBody []byte) (*x509.Certificate, error) {
	if len(certMsgBody) < 6 {
		return nil, errors.New("certificate list missing")
	}

	listLen := int(certMsgBody[0])<<16 | int(certMsgBody[1])<<8 | int(certMsgBody[2])
	if listLen < 3 || 3+listLen > len(certMsgBody) {
		return nil, errors.New("certificate list invalid")
	}

	firstLen := int(certMsgBody[3])<<16 | int(certMsgBody[4])<<8 | int(certMsgBody[5])
	if firstLen == 0 || 6+firstLen > 3+listLen {
		return nil, errors.New("first certificate invalid")
	}

	return x509.ParseCertificate(certMsgBody[6 : 6+firstLen])
}

// AppendClientHelloExtension appends a TLS extension to a marshaled ClientHello
// handshake message (starting with the 4-byte handshake header) and updates the
// 24-bit handshake length and 16-bit extensions length fields.
func AppendClientHelloExtension(clientHello []byte, extType uint16, extData []byte) ([]byte, error) {
	if len(clientHello) < 4 || clientHello[0] != handshakeTypeClientHello {
		return nil, errors.New("invalid ClientHello handshake header")
	}

	hsLen := int(clientHello[1])<<16 | int(clientHello[2])<<8 | int(clientHello[3])
	if 4+hsLen != len(clientHello) {
		return nil, errors.New("ClientHello handshake length mismatch")
	}

	pos := 4
	// legacy_version (2) + random (32)
	if pos+helloVersionRandomLen > len(clientHello) {
		return nil, errors.New("ClientHello truncated before session_id")
	}
	pos += helloVersionRandomLen

	// session_id
	if pos+1 > len(clientHello) {
		return nil, errors.New("ClientHello truncated at session_id length")
	}
	sidLen := int(clientHello[pos])
	pos++
	if pos+sidLen > len(clientHello) {
		return nil, errors.New("ClientHello truncated in session_id")
	}
	pos += sidLen

	// cipher_suites
	if pos+2 > len(clientHello) {
		return nil, errors.New("ClientHello truncated at cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(clientHello[pos : pos+2]))
	pos += 2
	if pos+csLen > len(clientHello) {
		return nil, errors.New("ClientHello truncated in cipher_suites")
	}
	pos += csLen

	// compression_methods
	if pos+1 > len(clientHello) {
		return nil, errors.New("ClientHello truncated at compression_methods length")
	}
	compLen := int(clientHello[pos])
	pos++
	if pos+compLen > len(clientHello) {
		return nil, errors.New("ClientHello truncated in compression_methods")
	}
	pos += compLen

	if len(extData) > math.MaxUint16 {
		return nil, fmt.Errorf("tls extension data too large: %d bytes", len(extData))
	}

	entryLen := 4 + len(extData)
	var (
		out      []byte
		newExt   int
		newHSLen int
	)

	if pos == len(clientHello) {
		// No extensions block present yet.
		newExt = entryLen
		newHSLen = hsLen + 2 + entryLen
		if newExt > math.MaxUint16 {
			return nil, fmt.Errorf("tls extensions block too large: %d bytes", newExt)
		}
		if newHSLen > maxHandshakeLen {
			return nil, fmt.Errorf("tls handshake message too large: %d bytes", newHSLen)
		}

		out = make([]byte, len(clientHello)+2+entryLen)
		copy(out, clientHello)
		binary.BigEndian.PutUint16(out[pos:pos+2], uint16(newExt)) // #nosec G115 -- checked against math.MaxUint16 above.
		extOff := pos + 2
		binary.BigEndian.PutUint16(out[extOff:extOff+2], extType)
		binary.BigEndian.PutUint16(out[extOff+2:extOff+4], uint16(len(extData))) // #nosec G115 -- checked against math.MaxUint16 above.
		copy(out[extOff+4:], extData)
	} else {
		if pos+2 > len(clientHello) {
			return nil, errors.New("ClientHello truncated at extensions length")
		}

		existingExtLen := int(binary.BigEndian.Uint16(clientHello[pos : pos+2]))
		if pos+2+existingExtLen != len(clientHello) {
			return nil, errors.New("ClientHello extensions length mismatch")
		}

		newExt = existingExtLen + entryLen
		newHSLen = hsLen + entryLen
		if newExt > math.MaxUint16 {
			return nil, fmt.Errorf("tls extensions block too large: %d bytes", newExt)
		}
		if newHSLen > maxHandshakeLen {
			return nil, fmt.Errorf("tls handshake message too large: %d bytes", newHSLen)
		}

		out = make([]byte, len(clientHello)+entryLen)
		copy(out, clientHello)
		binary.BigEndian.PutUint16(out[pos:pos+2], uint16(newExt)) // #nosec G115 -- checked against math.MaxUint16 above.
		extOff := len(clientHello)
		binary.BigEndian.PutUint16(out[extOff:extOff+2], extType)
		binary.BigEndian.PutUint16(out[extOff+2:extOff+4], uint16(len(extData))) // #nosec G115 -- checked against math.MaxUint16 above.
		copy(out[extOff+4:], extData)
	}

	out[1] = byte(newHSLen >> 16) // #nosec G115 -- checked against maxHandshakeLen above.
	out[2] = byte(newHSLen >> 8)  // #nosec G115 -- checked against maxHandshakeLen above.
	out[3] = byte(newHSLen)       // #nosec G115 -- checked against maxHandshakeLen above.

	return out, nil
}

// AppendHeartbeatExtension appends the RFC 6520 heartbeat extension (0x000f)
// with the given mode (1 = peer_allowed_to_send, 2 = peer_not_allowed_to_send).
func AppendHeartbeatExtension(clientHello []byte, mode uint8) ([]byte, error) {
	if mode != HeartbeatModePeerAllowedToSend && mode != HeartbeatModePeerNotAllowedToSend {
		return nil, fmt.Errorf("invalid heartbeat mode: %d", mode)
	}

	return AppendClientHelloExtension(clientHello, ExtensionHeartbeat, []byte{mode})
}

// ParseServerHelloHeartbeatMode parses a raw ServerHello handshake message
// (including its 4-byte handshake header) and returns the RFC 6520 heartbeat
// extension mode if present.
func ParseServerHelloHeartbeatMode(serverHelloRaw []byte) (uint8, bool, error) {
	if len(serverHelloRaw) < 4 || serverHelloRaw[0] != handshakeTypeServerHello {
		return 0, false, errors.New("invalid ServerHello handshake header")
	}

	hsLen := int(serverHelloRaw[1])<<16 | int(serverHelloRaw[2])<<8 | int(serverHelloRaw[3])
	if 4+hsLen != len(serverHelloRaw) {
		return 0, false, errors.New("ServerHello handshake length mismatch")
	}

	body := serverHelloRaw[4:]
	// server_version (2) + random (32)
	if len(body) < helloVersionRandomLen {
		return 0, false, errors.New("ServerHello truncated before session_id")
	}
	pos := helloVersionRandomLen

	// session_id
	if pos+1 > len(body) {
		return 0, false, errors.New("ServerHello truncated at session_id length")
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return 0, false, errors.New("ServerHello truncated in session_id")
	}
	pos += sidLen

	// cipher_suite (2) + compression_method (1)
	if pos+3 > len(body) {
		return 0, false, errors.New("ServerHello truncated before extensions")
	}
	pos += 3

	if pos == len(body) {
		return 0, false, nil
	}

	if pos+2 > len(body) {
		return 0, false, errors.New("ServerHello truncated at extensions length")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extLen != len(body) {
		return 0, false, errors.New("ServerHello extensions length mismatch")
	}

	exts := body[pos : pos+extLen]
	for len(exts) > 0 {
		if len(exts) < 4 {
			return 0, false, errors.New("ServerHello extension header truncated")
		}
		eType := binary.BigEndian.Uint16(exts[0:2])
		eLen := int(binary.BigEndian.Uint16(exts[2:4]))
		if 4+eLen > len(exts) {
			return 0, false, errors.New("ServerHello extension data truncated")
		}
		eData := exts[4 : 4+eLen]
		exts = exts[4+eLen:]

		if eType == ExtensionHeartbeat {
			if eLen != 1 || (eData[0] != HeartbeatModePeerAllowedToSend && eData[0] != HeartbeatModePeerNotAllowedToSend) {
				return 0, false, fmt.Errorf("invalid heartbeat extension payload length=%d", eLen)
			}

			return eData[0], true, nil
		}
	}

	return 0, false, nil
}

// LockedBuffer is a concurrency-safe byte buffer suitable for tls.Config.KeyLogWriter.
type LockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write appends p to the buffer while holding the mutex.
func (b *LockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

// Bytes returns a copy of the buffered contents.
func (b *LockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	return append([]byte(nil), b.buf.Bytes()...)
}

// ParseKeyLogMasterSecret extracts the most recent CLIENT_RANDOM and master secret from NSS key log data.
func ParseKeyLogMasterSecret(logData []byte) ([]byte, []byte, error) {
	lines := strings.Split(string(logData), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		fields := strings.Fields(strings.TrimSpace(lines[i]))
		if len(fields) != 3 || fields[0] != "CLIENT_RANDOM" {
			continue
		}

		clientRandom, err := hex.DecodeString(fields[1])
		if err != nil || len(clientRandom) != 32 {
			continue
		}

		masterSecret, err := hex.DecodeString(fields[2])
		if err != nil || len(masterSecret) != 48 {
			continue
		}

		return clientRandom, masterSecret, nil
	}

	return nil, nil, errors.New("CLIENT_RANDOM master secret not found in key log")
}
