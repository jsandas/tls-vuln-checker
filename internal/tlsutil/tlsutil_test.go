package tlsutil

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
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
	if err := ApplyContextDeadline(context.Background(), conn); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastDeadline.IsZero() {
		t.Fatalf("expected zero deadline without ctx deadline, got %v", conn.LastDeadline)
	}

	short := time.Now().Add(200 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), short)
	defer cancel()

	if err := ApplyContextDeadline(ctx, conn); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastDeadline.Equal(short) {
		t.Fatalf("expected deadline %v, got %v", short, conn.LastDeadline)
	}

	if err := ApplyDeadline(ctx, conn, 5*time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastDeadline.Equal(short) {
		t.Fatalf("expected ApplyDeadline to clamp to ctx deadline %v, got %v", short, conn.LastDeadline)
	}

	if err := ApplyReadDeadline(ctx, conn, 5*time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastReadDeadline.Equal(short) {
		t.Fatalf("expected ApplyReadDeadline to clamp to ctx deadline %v, got %v", short, conn.LastReadDeadline)
	}

	if err := ApplyWriteDeadline(ctx, conn, 5*time.Second); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastWriteDeadline.Equal(short) {
		t.Fatalf("expected ApplyWriteDeadline to clamp to ctx deadline %v, got %v", short, conn.LastWriteDeadline)
	}

	if err := ResetReadDeadline(ctx, conn); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastReadDeadline.Equal(short) {
		t.Fatalf("expected ResetReadDeadline to preserve ctx deadline %v, got %v", short, conn.LastReadDeadline)
	}

	if err := ResetReadDeadline(context.Background(), conn); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !conn.LastReadDeadline.IsZero() {
		t.Fatalf("expected ResetReadDeadline to clear deadline without ctx deadline, got %v", conn.LastReadDeadline)
	}

	before := time.Now().Add(50 * time.Millisecond)
	if err := ApplyReadDeadline(context.Background(), conn, 50*time.Millisecond); err != nil {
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

	shortMS := "CLIENT_RANDOM " + hex.EncodeToString(cr) + " " + hex.EncodeToString(bytes.Repeat([]byte{0x33}, 16)) + "\n"
	if _, _, err := ParseKeyLogMasterSecret([]byte(shortMS)); err == nil {
		t.Fatal("expected error when master secret length is not 48 bytes")
	}
}

func TestIsTLSAlert(t *testing.T) {
	t.Parallel()

	if IsTLSAlert(nil) {
		t.Fatal("expected false for nil")
	}
	if !IsTLSAlert(&AlertError{Level: AlertLevelFatal, Description: 40}) {
		t.Fatal("expected true for *AlertError")
	}
	if !IsTLSAlert(tls.AlertError(40)) {
		t.Fatal("expected true for tls.AlertError")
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

func TestDialAndStartTLS(t *testing.T) {
	t.Parallel()

	t.Run("success applies and reapplies deadline", func(t *testing.T) {
		t.Parallel()

		stub := &testutil.StubConn{}
		deadline := time.Now().Add(time.Second)
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()

		var gotAddr string
		startTLSCalled := false
		conn, err := DialAndStartTLS(
			ctx,
			func(_ context.Context, _, addr string) (net.Conn, error) {
				gotAddr = addr
				return stub, nil
			},
			func(_ context.Context, c net.Conn, port string) error {
				startTLSCalled = true
				if port != "443" {
					t.Errorf("expected port 443, got %s", port)
				}
				_ = c.SetDeadline(time.Time{})
				return nil
			},
			"example.com",
			"443",
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if conn != stub || gotAddr != "example.com:443" || !startTLSCalled {
			t.Fatalf("unexpected state: addr=%q startTLSCalled=%v", gotAddr, startTLSCalled)
		}
		if !stub.LastDeadline.Equal(deadline) {
			t.Fatalf("expected deadline reapplied %v, got %v", deadline, stub.LastDeadline)
		}
	})

	t.Run("dial error", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial failed")
		_, err := DialAndStartTLS(
			context.Background(),
			func(context.Context, string, string) (net.Conn, error) { return nil, dialErr },
			testutil.NoopStartTLS,
			"example.com",
			"443",
		)
		if !errors.Is(err, dialErr) {
			t.Fatalf("expected %v, got %v", dialErr, err)
		}
	})

	t.Run("starttls error wraps and returns", func(t *testing.T) {
		t.Parallel()

		stlsErr := errors.New("starttls boom")
		_, err := DialAndStartTLS(
			context.Background(),
			func(context.Context, string, string) (net.Conn, error) { return &testutil.StubConn{}, nil },
			func(context.Context, net.Conn, string) error { return stlsErr },
			"example.com",
			"587",
		)
		if !errors.Is(err, stlsErr) || !strings.Contains(err.Error(), "starttls:") {
			t.Fatalf("expected wrapped starttls error, got %v", err)
		}
	})

	t.Run("deadline error returns error", func(t *testing.T) {
		t.Parallel()

		dlErr := errors.New("deadline boom")
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Second))
		defer cancel()

		_, err := DialAndStartTLS(
			ctx,
			func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
			},
			testutil.NoopStartTLS,
			"example.com",
			"443",
		)
		if !errors.Is(err, dlErr) {
			t.Fatalf("expected %v, got %v", dlErr, err)
		}
	})
}

func TestHandshakeReader(t *testing.T) {
	t.Parallel()

	t.Run("coalesced and fragmented messages", func(t *testing.T) {
		t.Parallel()

		msg1 := []byte{0x02, 0x00, 0x00, 0x02, 0xaa, 0xbb}
		msg2 := []byte{0x0b, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}
		msg3 := []byte{0x0e, 0x00, 0x00, 0x00}

		// Coalesce msg1 + first half of msg2 in record 1, skip a CCS record, then send rest in record 2.
		rec1 := testutil.BuildTLSRecord(t, RecordTypeHandshake, tls.VersionTLS12, append(append([]byte(nil), msg1...), msg2[:5]...))
		ccsRec := testutil.BuildTLSRecord(t, RecordTypeChangeCipherSpec, tls.VersionTLS12, []byte{0x01})
		rec2 := testutil.BuildTLSRecord(t, RecordTypeHandshake, tls.VersionTLS12, append(append([]byte(nil), msg2[5:]...), msg3...))
		stream := append(append(rec1, ccsRec...), rec2...)

		hr := NewHandshakeReader(bytes.NewReader(stream))
		for i, want := range [][]byte{msg1, msg2, msg3} {
			got, err := hr.Next()
			if err != nil {
				t.Fatalf("message %d unexpected error: %v", i, err)
			}
			if got.Type != want[0] || !bytes.Equal(got.Raw, want) || !bytes.Equal(got.Body, want[4:]) || got.Version != tls.VersionTLS12 {
				t.Fatalf("message %d mismatch: got=%+v want=%x", i, got, want)
			}
		}
	})

	t.Run("alert errors", func(t *testing.T) {
		t.Parallel()

		alertRec := testutil.BuildTLSRecord(t, RecordTypeAlert, tls.VersionTLS12, []byte{AlertLevelFatal, 0x28})
		_, err := NewHandshakeReader(bytes.NewReader(alertRec)).Next()
		var alertErr *AlertError
		if !errors.As(err, &alertErr) || alertErr.Malformed || alertErr.Level != AlertLevelFatal || alertErr.Description != 0x28 {
			t.Fatalf("unexpected alert error: %T %v", err, err)
		}

		badAlert := testutil.BuildTLSRecord(t, RecordTypeAlert, tls.VersionTLS12, []byte{AlertLevelFatal})
		_, err = NewHandshakeReader(bytes.NewReader(badAlert)).Next()
		if !errors.As(err, &alertErr) || !alertErr.Malformed || alertErr.PayloadLen != 1 {
			t.Fatalf("expected malformed alert error, got %T %v", err, err)
		}
	})

	t.Run("oversized message and empty record guard", func(t *testing.T) {
		t.Parallel()

		big := testutil.BuildTLSRecord(t, RecordTypeHandshake, tls.VersionTLS12, []byte{0x02, 0x20, 0x00, 0x00})
		if _, err := NewHandshakeReader(bytes.NewReader(big)).Next(); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Fatalf("expected too large error, got %v", err)
		}

		var emptyStream []byte
		for i := 0; i < maxNonHandshakeRecords+1; i++ {
			emptyStream = append(emptyStream, testutil.BuildTLSRecord(t, RecordTypeHandshake, tls.VersionTLS12, nil)...)
		}
		if _, err := NewHandshakeReader(bytes.NewReader(emptyStream)).Next(); err == nil || !strings.Contains(err.Error(), "exceeded") {
			t.Fatalf("expected non-handshake/empty limit error, got %v", err)
		}
	})
}

func TestExtractLeafCertificate(t *testing.T) {
	t.Parallel()

	tlsCert := testutil.GenerateSelfSignedCert(t)
	der := tlsCert.Certificate[0]
	listLen := 3 + len(der)
	body := make([]byte, 3+3+len(der))
	body[0] = byte(listLen >> 16)
	body[1] = byte(listLen >> 8)
	body[2] = byte(listLen)
	body[3] = byte(len(der) >> 16)
	body[4] = byte(len(der) >> 8)
	body[5] = byte(len(der))
	copy(body[6:], der)

	cert, err := ExtractLeafCertificate(body)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want, _ := x509.ParseCertificate(der)
	if !bytes.Equal(cert.Raw, want.Raw) {
		t.Fatal("extracted certificate does not match input")
	}

	badCases := [][]byte{
		nil,
		{0x00, 0x00, 0x00},
		{0x00, 0x00, 0x02, 0x00, 0x00, 0x00},
		{0x00, 0x00, 0x10, 0x00, 0x00, 0x01, 0xaa},
		{0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xaa},
		{0x00, 0x00, 0x04, 0x00, 0x00, 0x05, 0xaa},
	}
	for i, bad := range badCases {
		if _, err := ExtractLeafCertificate(bad); err == nil {
			t.Errorf("case %d: expected error for malformed certificate body", i)
		}
	}
}

func TestHeartbeatExtensionHelpers(t *testing.T) {
	t.Parallel()

	t.Run("append to ClientHello with and without extensions", func(t *testing.T) {
		t.Parallel()

		chNoExt := &ftls.ClientHelloMsg{
			Vers:               ftls.VersionTLS12,
			Random:             bytes.Repeat([]byte{0x01}, 32),
			SessionId:          []byte{},
			CipherSuites:       []uint16{ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
			CompressionMethods: []uint8{ftls.CompressionNone},
		}
		rawNoExt, err := chNoExt.MarshalMsg(false)
		if err != nil {
			t.Fatalf("marshal ClientHello: %v", err)
		}

		withHB, err := AppendHeartbeatExtension(rawNoExt, HeartbeatModePeerAllowedToSend)
		if err != nil {
			t.Fatalf("AppendHeartbeatExtension (no ext) failed: %v", err)
		}
		if !bytes.HasSuffix(withHB, []byte{0x00, 0x0f, 0x00, 0x01, 0x01}) {
			t.Fatalf("expected heartbeat extension suffix, got %x", withHB[len(withHB)-8:])
		}
		hsLen := int(withHB[1])<<16 | int(withHB[2])<<8 | int(withHB[3])
		if hsLen != len(withHB)-4 {
			t.Fatalf("handshake length mismatch: got %d want %d", hsLen, len(withHB)-4)
		}
		parsedCH := &ftls.ClientHelloMsg{}
		if !parsedCH.Unmarshal(withHB) {
			t.Fatal("failed to unmarshal modified ClientHello (no prior ext)")
		}

		chWithExt := &ftls.ClientHelloMsg{
			Vers:                         ftls.VersionTLS12,
			Random:                       bytes.Repeat([]byte{0x02}, 32),
			SessionId:                    []byte{},
			ServerName:                   "example.com",
			CipherSuites:                 []uint16{ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			CompressionMethods:           []uint8{ftls.CompressionNone},
			SecureRenegotiationSupported: true,
		}
		rawWithExt, err := chWithExt.MarshalMsg(false)
		if err != nil {
			t.Fatalf("marshal ClientHello with ext: %v", err)
		}
		withHB2, err := AppendHeartbeatExtension(rawWithExt, HeartbeatModePeerNotAllowedToSend)
		if err != nil {
			t.Fatalf("AppendHeartbeatExtension (with ext) failed: %v", err)
		}
		if !bytes.HasSuffix(withHB2, []byte{0x00, 0x0f, 0x00, 0x01, 0x02}) {
			t.Fatalf("expected heartbeat extension suffix, got %x", withHB2[len(withHB2)-8:])
		}
		hsLen2 := int(withHB2[1])<<16 | int(withHB2[2])<<8 | int(withHB2[3])
		if hsLen2 != len(withHB2)-4 {
			t.Fatalf("handshake length mismatch: got %d want %d", hsLen2, len(withHB2)-4)
		}
		parsedCH2 := &ftls.ClientHelloMsg{}
		if !parsedCH2.Unmarshal(withHB2) || parsedCH2.ServerName != "example.com" {
			t.Fatal("failed to unmarshal modified ClientHello (with prior ext)")
		}

		if _, err := AppendHeartbeatExtension(rawNoExt, 0); err == nil {
			t.Fatal("expected error for invalid heartbeat mode")
		}
		if _, err := AppendHeartbeatExtension([]byte{0x02, 0x00, 0x00, 0x00}, HeartbeatModePeerAllowedToSend); err == nil {
			t.Fatal("expected error for non-ClientHello")
		}
	})

	t.Run("parse ServerHello heartbeat mode", func(t *testing.T) {
		t.Parallel()

		buildSH := func(exts []byte) []byte {
			body := make([]byte, 0, 40+len(exts))
			body = append(body, 0x03, 0x03)
			body = append(body, make([]byte, 32)...)
			body = append(body, 0x00) // session id len
			body = append(body, 0x00, 0x2f)
			body = append(body, 0x00) // compression
			if exts != nil {
				var lenBuf [2]byte
				binary.BigEndian.PutUint16(lenBuf[:], uint16(len(exts)))
				body = append(body, lenBuf[:]...)
				body = append(body, exts...)
			}
			msg := make([]byte, 4+len(body))
			msg[0] = 0x02
			msg[1] = byte(len(body) >> 16)
			msg[2] = byte(len(body) >> 8)
			msg[3] = byte(len(body))
			copy(msg[4:], body)
			return msg
		}

		// No extensions
		if _, ok, err := ParseServerHelloHeartbeatMode(buildSH(nil)); err != nil || ok {
			t.Fatalf("expected (false, nil), got (%v, %v)", ok, err)
		}

		// Other extension only
		otherExt := []byte{0xff, 0x01, 0x00, 0x01, 0x00}
		if _, ok, err := ParseServerHelloHeartbeatMode(buildSH(otherExt)); err != nil || ok {
			t.Fatalf("expected (false, nil), got (%v, %v)", ok, err)
		}

		// Mode 1
		hb1 := append(append([]byte(nil), otherExt...), 0x00, 0x0f, 0x00, 0x01, 0x01)
		if mode, ok, err := ParseServerHelloHeartbeatMode(buildSH(hb1)); err != nil || !ok || mode != 1 {
			t.Fatalf("expected (1, true, nil), got (%d, %v, %v)", mode, ok, err)
		}

		// Mode 2
		hb2 := []byte{0x00, 0x0f, 0x00, 0x01, 0x02}
		if mode, ok, err := ParseServerHelloHeartbeatMode(buildSH(hb2)); err != nil || !ok || mode != 2 {
			t.Fatalf("expected (2, true, nil), got (%d, %v, %v)", mode, ok, err)
		}

		// Malformed heartbeat extension
		badHB := []byte{0x00, 0x0f, 0x00, 0x01, 0x09}
		if _, _, err := ParseServerHelloHeartbeatMode(buildSH(badHB)); err == nil {
			t.Fatal("expected error for invalid heartbeat mode in ServerHello")
		}
		badHeader := []byte{0x01, 0x00, 0x00, 0x00}
		if _, _, err := ParseServerHelloHeartbeatMode(badHeader); err == nil {
			t.Fatal("expected error for non-ServerHello")
		}
	})
}

type nthDeadlineConn struct {
	testutil.StubConn
	failAt int
	calls  int
	err    error
}

func (c *nthDeadlineConn) SetDeadline(t time.Time) error {
	c.calls++
	if c.calls == c.failAt {
		return c.err
	}
	return c.StubConn.SetDeadline(t)
}

func TestAdditionalCoverage(t *testing.T) {
	t.Parallel()

	t.Run("AlertError formatting", func(t *testing.T) {
		t.Parallel()

		if got := (&AlertError{Level: AlertLevelFatal, Description: 0x28}).Error(); !strings.Contains(got, "0x28") {
			t.Fatalf("unexpected alert error string: %q", got)
		}
		if got := (&AlertError{Malformed: true, PayloadLen: 1}).Error(); !strings.Contains(got, "malformed") {
			t.Fatalf("unexpected malformed alert error string: %q", got)
		}
	})

	t.Run("DialAndStartTLS defaults and second deadline failure", func(t *testing.T) {
		t.Parallel()

		// Nil dial with canceled context exercises default dialer.
		ctxCanceled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := DialAndStartTLS(ctxCanceled, nil, nil, "127.0.0.1", "443"); err == nil {
			t.Fatal("expected error for canceled context with default dialer")
		}

		// Nil startTLS with port 443 succeeds via no-op default STARTTLS.
		stub := &testutil.StubConn{}
		conn, err := DialAndStartTLS(
			context.Background(),
			func(context.Context, string, string) (net.Conn, error) { return stub, nil },
			nil,
			"example.com",
			"443",
		)
		if err != nil || conn != stub {
			t.Fatalf("expected success with default startTLS on 443, got (%v, %v)", conn, err)
		}

		// Second ApplyContextDeadline failure after startTLS succeeds.
		dlErr := errors.New("second deadline boom")
		dc := &nthDeadlineConn{failAt: 2, err: dlErr}
		ctx, cancel2 := context.WithDeadline(context.Background(), time.Now().Add(time.Second))
		defer cancel2()
		if _, err := DialAndStartTLS(
			ctx,
			func(context.Context, string, string) (net.Conn, error) { return dc, nil },
			testutil.NoopStartTLS,
			"example.com",
			"443",
		); !errors.Is(err, dlErr) {
			t.Fatalf("expected %v, got %v", dlErr, err)
		}
	})

	t.Run("HandshakeReader read error and IsConnectionClosed wrapped error", func(t *testing.T) {
		t.Parallel()

		readErr := errors.New("underlying read error")
		if _, err := NewHandshakeReader(&testutil.StubConn{ReadErr: readErr}).Next(); !errors.Is(err, readErr) {
			t.Fatalf("expected %v, got %v", readErr, err)
		}

		if !IsConnectionClosed(&net.OpError{Op: "read", Net: "tcp", Err: syscall.EPIPE}) {
			t.Fatal("expected wrapped EPIPE to be reported as closed")
		}
	})

	t.Run("AppendClientHelloExtension error branches", func(t *testing.T) {
		t.Parallel()

		makeCH := func(body []byte) []byte {
			msg := make([]byte, 4+len(body))
			msg[0] = handshakeTypeClientHello
			msg[1] = byte(len(body) >> 16)
			msg[2] = byte(len(body) >> 8)
			msg[3] = byte(len(body))
			copy(msg[4:], body)
			return msg
		}

		// Handshake length mismatch.
		if _, err := AppendClientHelloExtension([]byte{0x01, 0x00, 0x00, 0x05, 0x03, 0x03}, ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected handshake length mismatch error")
		}

		// Truncated before session_id (missing random).
		if _, err := AppendClientHelloExtension(makeCH([]byte{0x03, 0x03}), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation before session_id")
		}

		// Truncated at session_id length.
		verRand := append([]byte{0x03, 0x03}, make([]byte, 32)...)
		if _, err := AppendClientHelloExtension(makeCH(verRand), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation at session_id length")
		}

		// Truncated in session_id.
		if _, err := AppendClientHelloExtension(makeCH(append(append([]byte(nil), verRand...), 0x05, 0x01)), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation in session_id")
		}

		// Truncated at cipher_suites length.
		baseSID := append(append([]byte(nil), verRand...), 0x00)
		if _, err := AppendClientHelloExtension(makeCH(baseSID), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation at cipher_suites length")
		}

		// Truncated in cipher_suites.
		if _, err := AppendClientHelloExtension(makeCH(append(append([]byte(nil), baseSID...), 0x00, 0x04, 0x00)), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation in cipher_suites")
		}

		// Truncated at compression_methods length.
		baseCS := append(append([]byte(nil), baseSID...), 0x00, 0x02, 0x00, 0x2f)
		if _, err := AppendClientHelloExtension(makeCH(baseCS), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation at compression_methods length")
		}

		// Truncated in compression_methods.
		if _, err := AppendClientHelloExtension(makeCH(append(append([]byte(nil), baseCS...), 0x03, 0x00)), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation in compression_methods")
		}

		// Valid ClientHello without extensions.
		baseComp := append(append([]byte(nil), baseCS...), 0x01, 0x00)
		validNoExt := makeCH(baseComp)

		// Oversized extension data (> math.MaxUint16).
		if _, err := AppendClientHelloExtension(validNoExt, 0x0001, make([]byte, math.MaxUint16+1)); err == nil {
			t.Fatal("expected error for oversized extData")
		}

		// Trailing 1-byte extensions length.
		if _, err := AppendClientHelloExtension(makeCH(append(append([]byte(nil), baseComp...), 0x00)), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected truncation at extensions length")
		}

		// Extensions length mismatch.
		if _, err := AppendClientHelloExtension(makeCH(append(append([]byte(nil), baseComp...), 0x00, 0x10, 0x00)), ExtensionHeartbeat, []byte{1}); err == nil {
			t.Fatal("expected extensions length mismatch")
		}

		// Extensions block overflow when adding to no-ext ClientHello.
		if _, err := AppendClientHelloExtension(validNoExt, 0x0001, make([]byte, math.MaxUint16-2)); err == nil {
			t.Fatal("expected extensions block overflow (no-ext)")
		}

		// Extensions block overflow when adding to existing extensions block.
		existingExt := makeCH(append(append([]byte(nil), baseComp...), 0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00))
		if _, err := AppendClientHelloExtension(existingExt, 0x0001, make([]byte, math.MaxUint16-5)); err == nil {
			t.Fatal("expected extensions block overflow (existing ext)")
		}
	})

	t.Run("ParseServerHelloHeartbeatMode error branches", func(t *testing.T) {
		t.Parallel()

		makeSH := func(body []byte) []byte {
			msg := make([]byte, 4+len(body))
			msg[0] = handshakeTypeServerHello
			msg[1] = byte(len(body) >> 16)
			msg[2] = byte(len(body) >> 8)
			msg[3] = byte(len(body))
			copy(msg[4:], body)
			return msg
		}

		// Handshake length mismatch.
		if _, _, err := ParseServerHelloHeartbeatMode([]byte{0x02, 0x00, 0x00, 0x05, 0x03, 0x03}); err == nil {
			t.Fatal("expected handshake length mismatch")
		}

		// Truncated before session_id.
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH([]byte{0x03, 0x03})); err == nil {
			t.Fatal("expected truncation before session_id")
		}

		// Truncated at session_id length.
		verRand := append([]byte{0x03, 0x03}, make([]byte, 32)...)
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(verRand)); err == nil {
			t.Fatal("expected truncation at session_id length")
		}

		// Truncated in session_id.
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(append(append([]byte(nil), verRand...), 0x04, 0x01))); err == nil {
			t.Fatal("expected truncation in session_id")
		}

		// Truncated before extensions (missing cipher/compression).
		baseSID := append(append([]byte(nil), verRand...), 0x00)
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(baseSID)); err == nil {
			t.Fatal("expected truncation before extensions")
		}

		// Trailing 1-byte extensions length.
		baseComp := append(append([]byte(nil), baseSID...), 0x00, 0x2f, 0x00)
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(append(append([]byte(nil), baseComp...), 0x00))); err == nil {
			t.Fatal("expected truncation at extensions length")
		}

		// Extensions length mismatch.
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(append(append([]byte(nil), baseComp...), 0x00, 0x08, 0x00))); err == nil {
			t.Fatal("expected extensions length mismatch")
		}

		// Truncated extension header (<4 bytes).
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(append(append([]byte(nil), baseComp...), 0x00, 0x02, 0x00, 0x0f))); err == nil {
			t.Fatal("expected truncated extension header")
		}

		// Truncated extension data.
		if _, _, err := ParseServerHelloHeartbeatMode(makeSH(append(append([]byte(nil), baseComp...), 0x00, 0x05, 0x00, 0x0f, 0x00, 0x04, 0x01))); err == nil {
			t.Fatal("expected truncated extension data")
		}
	})
}
