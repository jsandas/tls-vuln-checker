package heartbleed

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const alertUnexpectedMessage uint8 = 10

func profileForVersion(host, port string, version uint16, suites []uint16) *tlsprofile.Profile {
	p := &tlsprofile.Profile{
		Host:                  host,
		Port:                  port,
		SupportedVersions:     []uint16{version},
		SupportedCipherSuites: make(map[uint16][]uint16),
	}
	if len(suites) > 0 {
		p.SupportedCipherSuites[version] = suites
	}

	return p
}

func buildServerHelloWithHB(t *testing.T, version uint16, withHB bool, mode uint8) []byte {
	t.Helper()

	body := make([]byte, 0, 50)
	body = append(body, byte(version>>8), byte(version))
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id len
	body = append(body, 0xc0, 0x2f)          // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	body = append(body, 0x00)                // null compression

	if withHB {
		ext := []byte{0x00, 0x0f, 0x00, 0x01, mode}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(ext)))
		body = append(body, lenBuf[:]...)
		body = append(body, ext...)
	}

	msg := make([]byte, 4+len(body))
	msg[0] = ftls.TypeServerHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)

	return msg
}

func TestHeartbleedExtensionDisabledModernTLS12(t *testing.T) {
	t.Parallel()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = rw.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}

	var h Heartbleed
	if err := h.CheckWithProfile(context.Background(), profileForVersion(host, port, ftls.VersionTLS12, nil)); err != nil {
		t.Fatalf("CheckWithProfile failed: %v", err)
	}

	if h.Vulnerable != result.NotVulnerable || h.ExtensionEnabled {
		t.Fatalf("got %s/%v, want %s/false", h.Vulnerable, h.ExtensionEnabled, result.NotVulnerable)
	}
}

func TestHeartbleedTLS13ShortCircuit(t *testing.T) {
	t.Parallel()

	dialCalled := false
	h := Heartbleed{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("should not dial")
		},
	}

	p13 := profileForVersion("example.com", "443", ftls.VersionTLS13, nil)
	if err := h.CheckWithProfile(context.Background(), p13); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if h.Vulnerable != result.NotVulnerable || h.ExtensionEnabled || dialCalled {
		t.Fatalf("got status=%s ext=%v dialed=%v, want no/false/false", h.Vulnerable, h.ExtensionEnabled, dialCalled)
	}

	if err := h.CheckVersionContext(context.Background(), "example.com", "443", ftls.VersionTLS13); err != nil {
		t.Fatalf("unexpected CheckVersionContext error: %v", err)
	}
	if h.Vulnerable != result.NotVulnerable || h.ExtensionEnabled {
		t.Fatalf("expected no/false for TLS 1.3 CheckVersionContext, got %s/%v", h.Vulnerable, h.ExtensionEnabled)
	}
}

func TestHeartbleedVulnerableResponses(t *testing.T) {
	t.Parallel()

	t.Run("single record response", func(t *testing.T) {
		t.Parallel()

		sh := buildServerHelloWithHB(t, ftls.VersionTLS12, true, tlsutil.HeartbeatModePeerAllowedToSend)
		shd := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
		hsRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, append(sh, shd...))

		leaked := make([]byte, 3+64)
		leaked[0] = tlsutil.HeartbeatMessageResponse
		binary.BigEndian.PutUint16(leaked[1:3], 64)
		hbRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, leaked)

		stub := &testutil.StubConn{Data: append(hsRec, hbRec...)}
		h := Heartbleed{
			StartTLS:    testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) { return stub, nil },
		}

		if err := h.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if !h.ExtensionEnabled || h.Vulnerable != result.Vulnerable {
			t.Fatalf("got ext=%v status=%s, want true/%s", h.ExtensionEnabled, h.Vulnerable, result.Vulnerable)
		}
	})

	t.Run("multi record fragmented response", func(t *testing.T) {
		t.Parallel()

		sh := buildServerHelloWithHB(t, ftls.VersionTLS12, true, tlsutil.HeartbeatModePeerAllowedToSend)
		shd := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
		hsRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, append(sh, shd...))

		// First record holds only the 3-byte heartbeat response header claiming 128 bytes.
		hbRec1 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, []byte{tlsutil.HeartbeatMessageResponse, 0x00, 0x80})
		// Second record carries leaked payload bytes.
		hbRec2 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, make([]byte, 32))

		stream := append(append(hsRec, hbRec1...), hbRec2...)
		stub := &testutil.StubConn{Data: stream}
		h := Heartbleed{
			StartTLS:    testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) { return stub, nil },
		}

		if err := h.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if !h.ExtensionEnabled || h.Vulnerable != result.Vulnerable {
			t.Fatalf("got ext=%v status=%s, want true/%s", h.ExtensionEnabled, h.Vulnerable, result.Vulnerable)
		}
	})
}

func TestHeartbleedPatchedWhenExtensionEnabled(t *testing.T) {
	t.Parallel()

	sh := buildServerHelloWithHB(t, ftls.VersionTLS12, true, tlsutil.HeartbeatModePeerAllowedToSend)
	shd := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
	hsRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, append(sh, shd...))

	cases := []struct {
		name string
		tail []byte
		err  error
	}{
		{
			name: "zero length heartbeat response",
			tail: testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, []byte{tlsutil.HeartbeatMessageResponse, 0x00, 0x00}),
		},
		{
			name: "alert record",
			tail: testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, alertUnexpectedMessage}),
		},
		{
			name: "connection close",
			err:  io.EOF,
		},
		{
			name: "timeout",
			err:  testutil.TimeoutErr{},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chunks := []testutil.ReadChunk{{Data: hsRec}}
			if len(tc.tail) > 0 {
				chunks = append(chunks, testutil.ReadChunk{Data: tc.tail})
			} else {
				chunks = append(chunks, testutil.ReadChunk{Err: tc.err})
			}

			stub := &testutil.StubConn{Chunks: chunks}
			h := Heartbleed{
				StartTLS:    testutil.NoopStartTLS,
				DialContext: func(context.Context, string, string) (net.Conn, error) { return stub, nil },
			}

			if err := h.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !h.ExtensionEnabled || h.Vulnerable != result.NotVulnerable {
				t.Fatalf("got ext=%v status=%s, want true/%s", h.ExtensionEnabled, h.Vulnerable, result.NotVulnerable)
			}
		})
	}
}

func TestHeartbleedIPLiteralOmitsSNIAndErrors(t *testing.T) {
	t.Parallel()

	for _, host := range []string{"127.0.0.1", "::1"} {
		rec, err := buildClientHello(host, ftls.VersionTLS12, nil)
		if err != nil {
			t.Fatalf("buildClientHello(%q) failed: %v", host, err)
		}
		ch := &ftls.ClientHelloMsg{}
		if !ch.Unmarshal(rec[5:]) {
			t.Fatalf("failed to unmarshal ClientHello for %q", host)
		}
		if ch.ServerName != "" {
			t.Fatalf("expected empty SNI for IP literal %q, got %q", host, ch.ServerName)
		}
	}

	buildErr := errors.New("profile failed")
	h := Heartbleed{
		ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
			return nil, buildErr
		},
	}
	if err := h.CheckContext(context.Background(), "example.com", "443"); !errors.Is(err, buildErr) {
		t.Fatalf("expected %v, got %v", buildErr, err)
	}
	if h.Vulnerable != result.Error {
		t.Fatalf("expected error status, got %s", h.Vulnerable)
	}

	if err := h.CheckWithProfile(context.Background(), nil); err == nil || h.Vulnerable != result.Error {
		t.Fatalf("expected error for nil profile, got err=%v status=%s", err, h.Vulnerable)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	hCanceled := Heartbleed{
		StartTLS: testutil.NoopStartTLS,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, errors.New("dial failed")
		},
	}
	if err := hCanceled.Check("example.com", "443"); err == nil {
		t.Fatal("expected dial error")
	}
	if err := hCanceled.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if hCanceled.Vulnerable != result.Error {
		t.Fatalf("expected vulnerable=%s, got %s", result.Error, hCanceled.Vulnerable)
	}
}
