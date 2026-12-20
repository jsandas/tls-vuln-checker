package tlsutil

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/internal/testutil"
)

func TestServerNameFromHost(t *testing.T) {
	t.Parallel()

	cases := []struct {
		host string
		want string
	}{
		{"127.0.0.1", ""},
		{"::1", ""},
		{"2001:db8::1", ""},
		{"example.com", "example.com"},
		{"", ""},
	}

	for _, tc := range cases {
		if got := ServerNameFromHost(tc.host); got != tc.want {
			t.Errorf("ServerNameFromHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestIsTimeoutError(t *testing.T) {
	t.Parallel()

	if !IsTimeoutError(testutil.TimeoutErr{}) {
		t.Fatal("expected TimeoutErr to be reported as timeout")
	}

	if IsTimeoutError(testutil.NonTimeoutNetErr{}) {
		t.Fatal("expected NonTimeoutNetErr not to be reported as timeout")
	}

	if IsTimeoutError(errors.New("plain")) {
		t.Fatal("expected plain error not to be reported as timeout")
	}

	if IsTimeoutError(nil) {
		t.Fatal("expected nil not to be reported as timeout")
	}
}

func TestIsConnectionClosedAndClosedOrTimeout(t *testing.T) {
	t.Parallel()

	closedErrs := []error{
		io.EOF,
		io.ErrUnexpectedEOF,
		net.ErrClosed,
		syscall.EPIPE,
		syscall.ECONNRESET,
		&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET},
		&net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE},
	}

	for _, err := range closedErrs {
		if !IsConnectionClosed(err) {
			t.Errorf("expected IsConnectionClosed(%v) = true", err)
		}
		if !IsClosedOrTimeout(err) {
			t.Errorf("expected IsClosedOrTimeout(%v) = true", err)
		}
	}

	if IsConnectionClosed(nil) || IsClosedOrTimeout(nil) {
		t.Fatal("expected nil to return false")
	}

	if IsConnectionClosed(testutil.TimeoutErr{}) {
		t.Fatal("expected TimeoutErr not to be reported as closed")
	}

	if !IsClosedOrTimeout(testutil.TimeoutErr{}) {
		t.Fatal("expected TimeoutErr to be reported by IsClosedOrTimeout")
	}

	if IsClosedOrTimeout(errors.New("other")) {
		t.Fatal("expected unrelated error to return false")
	}
}

func TestDeadlineHelpers(t *testing.T) {
	t.Parallel()

	conn := &testutil.StubConn{}
	if err := ApplyContextDeadline(conn, context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastDeadline.IsZero() {
		t.Fatalf("expected zero deadline without ctx deadline, got %v", conn.LastDeadline)
	}

	short := time.Now().Add(200 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), short)
	defer cancel()

	if err := ApplyContextDeadline(conn, ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastDeadline.Equal(short) {
		t.Fatalf("expected deadline %v, got %v", short, conn.LastDeadline)
	}

	if err := ApplyDeadline(conn, ctx, 5*time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastDeadline.Equal(short) {
		t.Fatalf("expected ApplyDeadline to clamp to ctx deadline %v, got %v", short, conn.LastDeadline)
	}

	if err := ApplyReadDeadline(conn, ctx, 5*time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastReadDeadline.Equal(short) {
		t.Fatalf("expected ApplyReadDeadline to clamp to ctx deadline %v, got %v", short, conn.LastReadDeadline)
	}

	if err := ApplyWriteDeadline(conn, ctx, 5*time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastWriteDeadline.Equal(short) {
		t.Fatalf("expected ApplyWriteDeadline to clamp to ctx deadline %v, got %v", short, conn.LastWriteDeadline)
	}

	if err := ResetReadDeadline(conn, ctx); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastReadDeadline.Equal(short) {
		t.Fatalf("expected ResetReadDeadline to preserve ctx deadline %v, got %v", short, conn.LastReadDeadline)
	}

	if err := ResetReadDeadline(conn, context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastReadDeadline.IsZero() {
		t.Fatalf("expected ResetReadDeadline to clear deadline without ctx deadline, got %v", conn.LastReadDeadline)
	}

	before := time.Now().Add(50 * time.Millisecond)
	if err := ApplyReadDeadline(conn, context.Background(), 50*time.Millisecond); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if conn.LastReadDeadline.Before(before.Add(-20 * time.Millisecond)) {
		t.Fatalf("expected fallback deadline near %v, got %v", before, conn.LastReadDeadline)
	}
}

func TestBuildAndReadTLSRecord(t *testing.T) {
	t.Parallel()

	payload := []byte("hello tls")
	rec, err := BuildTLSRecord(RecordTypeHandshake, tls.VersionTLS12, payload)
	if err != nil {
		t.Fatalf("BuildTLSRecord failed: %v", err)
	}

	recType, version, body, err := ReadTLSRecord(bytes.NewReader(rec))
	if err != nil {
		t.Fatalf("ReadTLSRecord failed: %v", err)
	}

	if recType != RecordTypeHandshake || version != tls.VersionTLS12 || !bytes.Equal(body, payload) {
		t.Fatalf("unexpected record: type=0x%02x version=0x%04x body=%q", recType, version, body)
	}

	if _, err := BuildTLSRecord(RecordTypeHandshake, tls.VersionTLS12, make([]byte, 65536)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected payload too large error, got %v", err)
	}

	if _, _, _, err := ReadTLSRecord(bytes.NewReader(rec[:3])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF for truncated header, got %v", err)
	}

	if _, _, _, err := ReadTLSRecord(bytes.NewReader(rec[:len(rec)-2])); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected ErrUnexpectedEOF for truncated body, got %v", err)
	}
}

func TestLockedBufferAndParseKeyLogMasterSecret(t *testing.T) {
	t.Parallel()

	var buf LockedBuffer
	cr := bytes.Repeat([]byte{0x11}, 32)
	ms := bytes.Repeat([]byte{0x22}, 48)
	line := "CLIENT_RANDOM " + hex.EncodeToString(cr) + " " + hex.EncodeToString(ms) + "\n"

	if _, err := buf.Write([]byte("INVALID LINE\n")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if _, err := buf.Write([]byte("CLIENT_RANDOM zzzz yyyy\n")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if _, err := buf.Write([]byte(line)); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	gotCR, gotMS, err := ParseKeyLogMasterSecret(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseKeyLogMasterSecret failed: %v", err)
	}

	if !bytes.Equal(gotCR, cr) || !bytes.Equal(gotMS, ms) {
		t.Fatal("parsed key log values do not match")
	}

	if _, _, err := ParseKeyLogMasterSecret([]byte("CLIENT_RANDOM aa bb\n")); err == nil {
		t.Fatal("expected error when valid CLIENT_RANDOM line is missing")
	}
}

func TestIsTLSAlert(t *testing.T) {
	t.Parallel()

	if IsTLSAlert(nil) {
		t.Fatal("expected false for nil")
	}
	if !IsTLSAlert(&net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}) {
		t.Fatal("expected true for remote TLS alert OpError")
	}
	if !IsTLSAlert(errors.New("remote error: tls: protocol version not supported")) {
		t.Fatal("expected true for wrapped remote TLS alert string")
	}
	if IsTLSAlert(errors.New("connection refused")) {
		t.Fatal("expected false for non-alert error")
	}
}
