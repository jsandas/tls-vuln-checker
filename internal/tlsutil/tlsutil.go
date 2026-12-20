package tlsutil

import (
	"bytes"
	"context"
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
)

// TLS record types and alert levels shared across vulnerability probes.
const (
	RecordTypeChangeCipherSpec uint8 = 0x14
	RecordTypeAlert            uint8 = 0x15
	RecordTypeHandshake        uint8 = 0x16
	RecordTypeApplicationData  uint8 = 0x17

	AlertLevelWarning uint8 = 1
	AlertLevelFatal   uint8 = 2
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
func ApplyContextDeadline(conn net.Conn, ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetDeadline(deadline)
	}

	return nil
}

// ResetReadDeadline clears conn's per-operation read deadline, preserving ctx's deadline if set.
func ResetReadDeadline(conn net.Conn, ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok {
		return conn.SetReadDeadline(deadline)
	}

	return conn.SetReadDeadline(time.Time{})
}

// ApplyDeadline sets conn's read/write deadline to the earlier of now+fallback and ctx.Deadline().
func ApplyDeadline(conn net.Conn, ctx context.Context, fallback time.Duration) error {
	return conn.SetDeadline(clampedDeadline(ctx, fallback))
}

// ApplyReadDeadline sets conn's read deadline to the earlier of now+fallback and ctx.Deadline().
func ApplyReadDeadline(conn net.Conn, ctx context.Context, fallback time.Duration) error {
	return conn.SetReadDeadline(clampedDeadline(ctx, fallback))
}

// ApplyWriteDeadline sets conn's write deadline to the earlier of now+fallback and ctx.Deadline().
func ApplyWriteDeadline(conn net.Conn, ctx context.Context, fallback time.Duration) error {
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
