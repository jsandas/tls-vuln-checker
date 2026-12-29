package heartbleed

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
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

type hbScriptConn struct {
	testutil.StubConn
	writeCalls     int
	failWriteAt    int
	failWriteErr   error
	writeDlCalls   int
	failWriteDlAt  int
	failWriteDlErr error
}

func (c *hbScriptConn) Write(p []byte) (int, error) {
	c.writeCalls++
	if c.failWriteAt > 0 && c.writeCalls == c.failWriteAt {
		return 0, c.failWriteErr
	}
	return c.StubConn.Write(p)
}

func (c *hbScriptConn) SetWriteDeadline(t time.Time) error {
	c.writeDlCalls++
	if c.failWriteDlAt > 0 && c.writeDlCalls == c.failWriteDlAt {
		return c.failWriteDlErr
	}
	return c.StubConn.SetWriteDeadline(t)
}

func TestHeartbleedAdditionalCoverage(t *testing.T) {
	t.Parallel()

	sh := buildServerHelloWithHB(t, ftls.VersionTLS12, true, tlsutil.HeartbeatModePeerAllowedToSend)
	shd := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
	hsRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, append(append([]byte(nil), sh...), shd...))
	alertRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})

	leaked := make([]byte, 3+32)
	leaked[0] = tlsutil.HeartbeatMessageResponse
	binary.BigEndian.PutUint16(leaked[1:3], 32)
	vulnHBRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, leaked)

	t.Run("default profileBuilderFunc and CheckContext happy path", func(t *testing.T) {
		t.Parallel()

		var zero Heartbleed
		if zero.profileBuilderFunc() == nil {
			t.Fatal("expected non-nil default ProfileBuilder")
		}

		h := Heartbleed{
			ProfileBuilder: func(_ context.Context, host, port string) (*tlsprofile.Profile, error) {
				return profileForVersion(host, port, ftls.VersionTLS12, nil), nil
			},
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: append(append([]byte(nil), hsRec...), vulnHBRec...)}, nil
			},
		}
		if err := h.CheckContext(context.Background(), "example.com", "443"); err != nil {
			t.Fatalf("CheckContext failed: %v", err)
		}
		if !h.ExtensionEnabled || h.Vulnerable != result.Vulnerable {
			t.Fatalf("expected true/yes, got %v/%s", h.ExtensionEnabled, h.Vulnerable)
		}
	})

	t.Run("multi-version fallback and all rejected", func(t *testing.T) {
		t.Parallel()

		sh10 := buildServerHelloWithHB(t, ftls.VersionTLS10, true, tlsutil.HeartbeatModePeerAllowedToSend)
		hs10 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, append(sh10, shd...))

		call := 0
		h := Heartbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				call++
				if call == 1 {
					return &testutil.StubConn{Data: alertRec}, nil
				}
				return &testutil.StubConn{Data: append(hs10, vulnHBRec...)}, nil
			},
		}

		p := &tlsprofile.Profile{
			Host:              "example.com",
			Port:              "443",
			SupportedVersions: []uint16{ftls.VersionTLS12, ftls.VersionTLS10},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionTLS12: {ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
				ftls.VersionTLS10: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
			},
		}
		if err := h.CheckWithProfile(context.Background(), p); err != nil {
			t.Fatalf("CheckWithProfile fallback failed: %v", err)
		}
		if !h.ExtensionEnabled || h.Vulnerable != result.Vulnerable || call != 2 {
			t.Fatalf("expected true/yes after 2 calls, got %v/%s/%d", h.ExtensionEnabled, h.Vulnerable, call)
		}

		// All versions rejected before ServerHello.
		hAll := Heartbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: alertRec}, nil
			},
		}
		if err := hAll.CheckWithProfile(context.Background(), p); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if hAll.ExtensionEnabled || hAll.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected false/no, got %v/%s", hAll.ExtensionEnabled, hAll.Vulnerable)
		}
	})

	t.Run("CheckVersionContext TLS 1.0 and TLS 1.2", func(t *testing.T) {
		t.Parallel()

		h := Heartbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: append(append([]byte(nil), hsRec...), vulnHBRec...)}, nil
			},
		}
		if err := h.CheckVersionContext(context.Background(), "example.com", "443", ftls.VersionTLS12); err != nil {
			t.Fatalf("CheckVersionContext failed: %v", err)
		}
		if !h.ExtensionEnabled || h.Vulnerable != result.Vulnerable {
			t.Fatalf("expected true/yes, got %v/%s", h.ExtensionEnabled, h.Vulnerable)
		}
	})

	t.Run("probeVersion write and handshake error paths", func(t *testing.T) {
		t.Parallel()

		boom := errors.New("boom")

		cases := []struct {
			name     string
			conn     net.Conn
			wantErr  bool
			wantStat string
		}{
			{
				name:     "clienthello write deadline error",
				conn:     &hbScriptConn{failWriteDlAt: 1, failWriteDlErr: boom},
				wantErr:  true,
				wantStat: result.Error,
			},
			{
				name:     "clienthello write error",
				conn:     &hbScriptConn{failWriteAt: 1, failWriteErr: boom},
				wantErr:  true,
				wantStat: result.Error,
			},
			{
				name:     "handshake EOF",
				conn:     &testutil.StubConn{ReadErr: io.EOF},
				wantStat: result.NotVulnerable,
			},
			{
				name:     "handshake non-closed read error",
				conn:     &testutil.StubConn{ReadErr: testutil.NonTimeoutNetErr{}},
				wantErr:  true,
				wantStat: result.Error,
			},
			{
				name:     "heartbeat write deadline error",
				conn:     &hbScriptConn{StubConn: testutil.StubConn{Data: hsRec}, failWriteDlAt: 2, failWriteDlErr: boom},
				wantErr:  true,
				wantStat: result.Error,
			},
			{
				name:     "heartbeat write closed",
				conn:     &hbScriptConn{StubConn: testutil.StubConn{Data: hsRec}, failWriteAt: 2, failWriteErr: io.EOF},
				wantStat: result.NotVulnerable,
			},
			{
				name:     "heartbeat write error",
				conn:     &hbScriptConn{StubConn: testutil.StubConn{Data: hsRec}, failWriteAt: 2, failWriteErr: boom},
				wantErr:  true,
				wantStat: result.Error,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				h := Heartbleed{
					StartTLS:    testutil.NoopStartTLS,
					DialContext: func(context.Context, string, string) (net.Conn, error) { return tc.conn, nil },
				}
				err := h.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil))
				if tc.wantErr && err == nil {
					t.Fatal("expected error, got nil")
				}
				if !tc.wantErr && err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if h.Vulnerable != tc.wantStat {
					t.Fatalf("got status=%s want=%s", h.Vulnerable, tc.wantStat)
				}
			})
		}
	})

	t.Run("readHeartbeatResponse edge cases", func(t *testing.T) {
		t.Parallel()

		boom := errors.New("boom")

		// SetReadDeadline error with live context -> NotVulnerable.
		if got, err := readHeartbeatResponse(context.Background(), &testutil.StubConn{SetReadDeadlineErr: boom}); err != nil || got != result.NotVulnerable {
			t.Fatalf("expected no/nil, got %s/%v", got, err)
		}

		// SetReadDeadline error with canceled context -> Error.
		ctxCanceled, cancel := context.WithCancel(context.Background())
		cancel()
		if got, err := readHeartbeatResponse(ctxCanceled, &testutil.StubConn{SetReadDeadlineErr: boom}); !errors.Is(err, context.Canceled) || got != result.Error {
			t.Fatalf("expected error/canceled, got %s/%v", got, err)
		}

		// Read error with canceled context -> Error.
		if got, err := readHeartbeatResponse(ctxCanceled, &testutil.StubConn{ReadErr: io.EOF}); !errors.Is(err, context.Canceled) || got != result.Error {
			t.Fatalf("expected error/canceled on read, got %s/%v", got, err)
		}

		// Malformed heartbeat record (too short).
		shortHB := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, []byte{tlsutil.HeartbeatMessageResponse})
		if got, err := readHeartbeatResponse(context.Background(), &testutil.StubConn{Data: shortHB}); err != nil || got != result.NotVulnerable {
			t.Fatalf("expected no/nil on short heartbeat, got %s/%v", got, err)
		}

		// Wrong heartbeat message type.
		wrongType := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHeartbeat, ftls.VersionTLS12, []byte{tlsutil.HeartbeatMessageRequest, 0x00, 0x10})
		if got, err := readHeartbeatResponse(context.Background(), &testutil.StubConn{Data: wrongType}); err != nil || got != result.NotVulnerable {
			t.Fatalf("expected no/nil on wrong hb type, got %s/%v", got, err)
		}

		// Skip one non-heartbeat record then detect vulnerable heartbeat.
		appData := testutil.BuildTLSRecord(t, tlsutil.RecordTypeApplicationData, ftls.VersionTLS12, []byte("noise"))
		if got, err := readHeartbeatResponse(context.Background(), &testutil.StubConn{Data: append(appData, vulnHBRec...)}); err != nil || got != result.Vulnerable {
			t.Fatalf("expected yes/nil after skipping app data, got %s/%v", got, err)
		}

		// Exceed maxNonHeartbeatRecord limit -> NotVulnerable.
		var spam []byte
		for i := 0; i < maxNonHeartbeatRecord; i++ {
			spam = append(spam, appData...)
		}
		if got, err := readHeartbeatResponse(context.Background(), &testutil.StubConn{Data: spam}); err != nil || got != result.NotVulnerable {
			t.Fatalf("expected no/nil after max non-heartbeat records, got %s/%v", got, err)
		}
	})
}

func TestJSONTagCanceledAndTimeoutWiring(t *testing.T) {
	t.Parallel()

	// ExtensionEnabled marshals as "extensionEnabled", not "extension".
	hb := Heartbleed{Vulnerable: result.Vulnerable, ExtensionEnabled: true}
	raw, err := json.Marshal(hb)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	if _, hasOld := m["extension"]; hasOld {
		t.Fatalf("unexpected legacy 'extension' key in JSON: %s", string(raw))
	}
	if v, hasNew := m["extensionEnabled"]; !hasNew || v != true {
		t.Fatalf("expected extensionEnabled=true in JSON, got %s", string(raw))
	}

	// Pre-canceled context resets ExtensionEnabled and sets Error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := hb.CheckWithProfile(ctx, profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); !errors.Is(err, context.Canceled) || hb.Status() != result.Error || hb.ExtensionEnabled {
		t.Fatalf("expected reset context.Canceled, got err=%v state=%+v", err, hb)
	}

	// Timeout wiring and fallback Profiler creation.
	want := 250 * time.Millisecond
	var hasDeadline bool
	var remaining time.Duration
	withTimeout := Heartbleed{
		Timeout: want,
		ProfileBuilder: func(ctx context.Context, _, _ string) (*tlsprofile.Profile, error) {
			dl, ok := ctx.Deadline()
			hasDeadline = ok
			remaining = time.Until(dl)

			return nil, errors.New("stop")
		},
	}
	_ = withTimeout.Check("example.com", "443")
	if !hasDeadline || remaining <= 0 || remaining > want+100*time.Millisecond {
		t.Fatalf("expected deadline near %v, got has=%v remaining=%v", want, hasDeadline, remaining)
	}

	// Upfront host/port and canceled ctx validation runs before ProfileBuilder.
	builderCalled := false
	guarded := Heartbleed{
		ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
			builderCalled = true

			return nil, errors.New("should not run")
		},
	}
	if err := guarded.CheckContext(context.Background(), "", "443"); err == nil || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected empty host error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
	}
	if err := guarded.CheckContext(context.Background(), "example.com", ""); err == nil || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected empty port error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
	}
	if err := guarded.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || guarded.Status() != result.Error || builderCalled {
		t.Fatalf("expected canceled error without calling builder, got err=%v status=%s called=%v", err, guarded.Status(), builderCalled)
	}

	fallback := Heartbleed{Timeout: 50 * time.Millisecond}
	if fallback.profileBuilderFunc() == nil {
		t.Fatal("expected non-nil fallback profile builder")
	}
}
