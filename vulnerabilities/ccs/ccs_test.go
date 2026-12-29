package ccs

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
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

func makeServerHello(t *testing.T, version, suite uint16) []byte {
	t.Helper()

	sh := &ftls.ServerHelloMsg{
		Vers:              version,
		Random:            make([]byte, 32),
		CipherSuite:       suite,
		CompressionMethod: ftls.CompressionNone,
	}
	raw, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	return raw
}

func makeServerHelloDone() []byte {
	return []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
}

func TestCheckCCS(t *testing.T) {
	t.Parallel()

	t.Run("SafeServer", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		lc := net.ListenConfig{}
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Failed to listen: %v", err)
		}
		defer ln.Close()

		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 2048)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := conn.Read(buf); readErr != nil {
				return
			}

			shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
			if _, writeErr := conn.Write(shd); writeErr != nil {
				return
			}

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := conn.Read(buf); readErr != nil {
				return
			}

			alertMsg := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS10, []byte{tlsutil.AlertLevelFatal, alertUnexpectedMessage})
			_, _ = conn.Write(alertMsg)
		}()

		host, port, _ := net.SplitHostPort(ln.Addr().String())
		r := CCSInjection{
			ProfileBuilder: func(_ context.Context, h, p string) (*tlsprofile.Profile, error) {
				return profileForVersion(h, p, ftls.VersionTLS10, nil), nil
			},
		}

		if err = r.Check(host, port); err != nil {
			t.Fatalf("Check failed with unexpected error: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable {
			t.Errorf("Expected not vulnerable, got: %s", r.Vulnerable)
		}
	})

	t.Run("ConnectFail", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("connection refused")
		r := CCSInjection{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, dialErr
			},
			StartTLS: testutil.NoopStartTLS,
		}

		err := r.Check("127.0.0.1", "1")
		if err == nil {
			t.Fatal("Expected a connection error, got nil")
		}
		if r.Vulnerable != result.Error {
			t.Errorf("Expected error status, got: %s", r.Vulnerable)
		}
	})

	t.Run("NoResponseServer", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		lc := net.ListenConfig{}
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Failed to listen: %v", err)
		}
		defer ln.Close()

		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 2048)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := conn.Read(buf); readErr != nil {
				return
			}

			shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
			_, _ = conn.Write(shd)
		}()

		host, port, _ := net.SplitHostPort(ln.Addr().String())
		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			ProfileBuilder: func(_ context.Context, h, p string) (*tlsprofile.Profile, error) {
				return profileForVersion(h, p, ftls.VersionTLS10, nil), nil
			},
		}

		if err = r.Check(host, port); err != nil {
			t.Fatalf("Check failed with unexpected error: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable {
			t.Errorf("Expected not vulnerable when server closes after CCS, got: %s", r.Vulnerable)
		}
	})

	t.Run("VulnerableServer", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		lc := net.ListenConfig{}
		ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Failed to listen: %v", err)
		}
		defer ln.Close()

		go func() {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()

			buf := make([]byte, 2048)
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := conn.Read(buf); readErr != nil {
				return
			}

			shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
			if _, writeErr := conn.Write(shd); writeErr != nil {
				return
			}

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := conn.Read(buf); readErr != nil {
				return
			}

			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, readErr := conn.Read(buf); readErr != nil {
				return
			}

			appData := testutil.BuildTLSRecord(t, tlsutil.RecordTypeApplicationData, ftls.VersionTLS10, []byte("hello"))
			_, _ = conn.Write(appData)
			_, _ = io.Copy(io.Discard, conn)
		}()

		host, port, _ := net.SplitHostPort(ln.Addr().String())
		r := CCSInjection{
			ProfileBuilder: func(_ context.Context, h, p string) (*tlsprofile.Profile, error) {
				return profileForVersion(h, p, ftls.VersionTLS10, nil), nil
			},
		}

		if err = r.Check(host, port); err != nil {
			t.Fatalf("Check failed with unexpected error: %v", err)
		}
		if r.Vulnerable != result.Vulnerable {
			t.Errorf("Expected vulnerable, got: %s", r.Vulnerable)
		}
	})

	t.Run("FatalAlertNonUnexpectedMessageIsNotVulnerable", func(t *testing.T) {
		t.Parallel()

		shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
		fatalAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS10, []byte{tlsutil.AlertLevelFatal, 0x46})
		stub := &testutil.StubConn{Data: append(shd, fatalAlert...)}

		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return stub, nil
			},
		}

		if err := r.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS10, nil)); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable {
			t.Errorf("Expected not vulnerable on fatal alert, got: %s", r.Vulnerable)
		}
	})

	t.Run("SuspiciousThenFatalIsNotVulnerable", func(t *testing.T) {
		t.Parallel()

		shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
		warningAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS10, []byte{tlsutil.AlertLevelWarning, alertUnexpectedMessage})
		fatalAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS10, []byte{tlsutil.AlertLevelFatal, alertUnexpectedMessage})
		stream := append(append(shd, warningAlert...), fatalAlert...)
		stub := &testutil.StubConn{Data: stream}

		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return stub, nil
			},
		}

		if err := r.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS10, nil)); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable {
			t.Errorf("Expected not vulnerable after fatal second response, got: %s", r.Vulnerable)
		}
	})

	t.Run("AppDataResponseIsVulnerable", func(t *testing.T) {
		t.Parallel()

		shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
		appData := testutil.BuildTLSRecord(t, tlsutil.RecordTypeApplicationData, ftls.VersionTLS10, []byte("hello"))
		stub := &testutil.StubConn{Data: append(shd, appData...)}

		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return stub, nil
			},
		}

		if err := r.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS10, nil)); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if r.Vulnerable != result.Vulnerable {
			t.Errorf("Expected vulnerable on AppData response, got: %s", r.Vulnerable)
		}
	})

	t.Run("TLS12NegotiatedRecordVersionAndCoalescedHandshake", func(t *testing.T) {
		t.Parallel()

		sh := makeServerHello(t, ftls.VersionTLS12, ftls.TLS_RSA_WITH_AES_128_GCM_SHA256)
		fakeCertBody := []byte{0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		fakeCert := append([]byte{ftls.TypeCertificate, 0x00, 0x00, byte(len(fakeCertBody))}, fakeCertBody...)
		coalesced := append(append(sh, fakeCert...), makeServerHelloDone()...)

		hsRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, coalesced)
		fatalAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, alertUnexpectedMessage})
		stub := &testutil.StubConn{Data: append(hsRec, fatalAlert...)}

		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return stub, nil
			},
		}

		profile := profileForVersion("example.com", "443", ftls.VersionTLS12, []uint16{
			ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			ftls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		})

		if err := r.CheckWithProfile(context.Background(), profile); err != nil {
			t.Fatalf("CheckWithProfile failed: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable {
			t.Fatalf("Expected not vulnerable, got %s", r.Vulnerable)
		}

		// Verify ClientHello record version is TLS 1.2 (0x0303) and trailing CCS record uses 0x0303.
		if len(stub.Written) < 11 {
			t.Fatalf("expected ClientHello and CCS to be written, got %d bytes", len(stub.Written))
		}
		chRecVer := binary.BigEndian.Uint16(stub.Written[1:3])
		if chRecVer != ftls.VersionTLS12 {
			t.Fatalf("expected ClientHello record version 0x0303, got 0x%04x", chRecVer)
		}

		chRecLen := int(binary.BigEndian.Uint16(stub.Written[3:5]))
		ccsOff := 5 + chRecLen
		if len(stub.Written) < ccsOff+6 {
			t.Fatalf("expected 6-byte CCS record at offset %d", ccsOff)
		}
		ccsRec := stub.Written[ccsOff : ccsOff+6]
		if ccsRec[0] != tlsutil.RecordTypeChangeCipherSpec || binary.BigEndian.Uint16(ccsRec[1:3]) != ftls.VersionTLS12 {
			t.Fatalf("expected TLS 1.2 CCS record, got %x", ccsRec)
		}

		// Verify only static RSA suite was offered (not ECDHE).
		chMsg := &ftls.ClientHelloMsg{}
		if !chMsg.Unmarshal(stub.Written[5:ccsOff]) {
			t.Fatal("failed to unmarshal ClientHello")
		}
		if len(chMsg.CipherSuites) != 1 || chMsg.CipherSuites[0] != ftls.TLS_RSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("expected only static RSA suite offered, got %x", chMsg.CipherSuites)
		}
	})

	t.Run("IPLiteralOmitsSNI", func(t *testing.T) {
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
	})

	t.Run("CheckWithProfileShortCircuitsAndValidates", func(t *testing.T) {
		t.Parallel()

		dialCalled := false
		r := CCSInjection{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				dialCalled = true
				return nil, errors.New("should not dial")
			},
		}

		// TLS 1.3-only profile short-circuits cleanly.
		p13 := profileForVersion("example.com", "443", ftls.VersionTLS13, nil)
		if err := r.CheckWithProfile(context.Background(), p13); err != nil {
			t.Fatalf("unexpected error for TLS 1.3-only profile: %v", err)
		}
		if r.Vulnerable != result.NotVulnerable || dialCalled {
			t.Fatalf("expected short-circuit not vulnerable without dialing, got status=%s dialed=%v", r.Vulnerable, dialCalled)
		}

		// Nil profile returns error.
		if err := r.CheckWithProfile(context.Background(), nil); err == nil || r.Vulnerable != result.Error {
			t.Fatalf("expected error for nil profile, got err=%v status=%s", err, r.Vulnerable)
		}
	})

	t.Run("ProfileBuilderErrorPropagates", func(t *testing.T) {
		t.Parallel()

		buildErr := errors.New("profile failed")
		builderCalled := false
		r := CCSInjection{
			ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
				builderCalled = true

				return nil, buildErr
			},
		}

		if err := r.CheckContext(context.Background(), "", "443"); err == nil || r.Vulnerable != result.Error || builderCalled {
			t.Fatalf("expected empty host error without calling builder, got err=%v status=%s called=%v", err, r.Vulnerable, builderCalled)
		}
		if err := r.CheckContext(context.Background(), "example.com", ""); err == nil || r.Vulnerable != result.Error || builderCalled {
			t.Fatalf("expected empty port error without calling builder, got err=%v status=%s called=%v", err, r.Vulnerable, builderCalled)
		}
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := r.CheckContext(canceledCtx, "example.com", "443"); !errors.Is(err, context.Canceled) || r.Vulnerable != result.Error || builderCalled {
			t.Fatalf("expected canceled error without calling builder, got err=%v status=%s called=%v", err, r.Vulnerable, builderCalled)
		}

		if err := r.CheckContext(context.Background(), "example.com", "443"); !errors.Is(err, buildErr) {
			t.Fatalf("expected %v, got %v", buildErr, err)
		}
		if r.Vulnerable != result.Error {
			t.Fatalf("expected error status, got %s", r.Vulnerable)
		}
	})

	t.Run("CanceledContextReturnsError", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return nil, ctx.Err()
			},
		}

		err := r.CheckContext(ctx, "example.com", "443")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if r.Vulnerable != result.Error {
			t.Fatalf("expected vulnerable=%s, got %s", result.Error, r.Vulnerable)
		}
	})
}

type ccsScriptConn struct {
	testutil.StubConn
	writeCalls    int
	failWriteAt   int
	failWriteErr  error
	readDlCalls   int
	failReadDlAt  int
	failReadDlErr error
}

func (c *ccsScriptConn) Write(p []byte) (int, error) {
	c.writeCalls++
	if c.failWriteAt > 0 && c.writeCalls == c.failWriteAt {
		return 0, c.failWriteErr
	}
	return c.StubConn.Write(p)
}

func (c *ccsScriptConn) SetReadDeadline(t time.Time) error {
	c.readDlCalls++
	if c.failReadDlAt > 0 && c.readDlCalls == c.failReadDlAt {
		return c.failReadDlErr
	}
	return c.StubConn.SetReadDeadline(t)
}

func TestCCSAdditionalCoverage(t *testing.T) {
	t.Parallel()

	t.Run("default profileBuilderFunc", func(t *testing.T) {
		t.Parallel()

		var zero CCSInjection
		if zero.profileBuilderFunc() == nil {
			t.Fatal("expected non-nil default ProfileBuilder")
		}
	})

	t.Run("selectCipherSuites non-RSA fallback and buildClientHello versions", func(t *testing.T) {
		t.Parallel()

		ecdheOnly := []uint16{ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
		p := profileForVersion("example.com", "443", ftls.VersionTLS12, ecdheOnly)
		got := selectCipherSuites(p, ftls.VersionTLS12)
		if len(got) != 1 || got[0] != ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
			t.Fatalf("expected fallback to profile suites, got %x", got)
		}

		// SSL 3.0 omits extensions.
		recSSL3, err := buildClientHello("example.com", ftls.VersionSSL30, nil)
		if err != nil {
			t.Fatalf("buildClientHello SSLv3 failed: %v", err)
		}
		if binary.BigEndian.Uint16(recSSL3[1:3]) != ftls.VersionSSL30 {
			t.Fatalf("expected SSLv3 record version, got 0x%04x", binary.BigEndian.Uint16(recSSL3[1:3]))
		}
	})

	t.Run("CheckWithProfile multi-version fallback and all rejected", func(t *testing.T) {
		t.Parallel()

		alertRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})
		shd := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS10, makeServerHelloDone())
		appData := testutil.BuildTLSRecord(t, tlsutil.RecordTypeApplicationData, ftls.VersionTLS10, []byte("ok"))

		call := 0
		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				call++
				if call == 1 {
					return &testutil.StubConn{Data: alertRec}, nil
				}
				return &testutil.StubConn{Data: append(shd, appData...)}, nil
			},
		}

		p := &tlsprofile.Profile{
			Host:              "example.com",
			Port:              "443",
			SupportedVersions: []uint16{ftls.VersionTLS12, ftls.VersionTLS10},
		}
		if err := r.CheckWithProfile(context.Background(), p); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if r.Vulnerable != result.Vulnerable || call != 2 {
			t.Fatalf("expected vulnerable after fallback (2 calls), got status=%s calls=%d", r.Vulnerable, call)
		}

		// All versions rejected before ServerHelloDone.
		rAll := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: alertRec}, nil
			},
		}
		if err := rAll.CheckWithProfile(context.Background(), p); err != nil {
			t.Fatalf("unexpected error when all rejected: %v", err)
		}
		if rAll.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable, got %s", rAll.Vulnerable)
		}
	})

	t.Run("probeVersion errors", func(t *testing.T) {
		t.Parallel()

		wrErr := errors.New("clienthello write failed")
		r := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{WriteErr: wrErr}, nil
			},
		}
		if err := r.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); !errors.Is(err, wrErr) || r.Vulnerable != result.Error {
			t.Fatalf("expected write error, got err=%v status=%s", err, r.Vulnerable)
		}

		// Closed during handshake -> NotVulnerable.
		rEOF := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{ReadErr: io.EOF}, nil
			},
		}
		if err := rEOF.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); err != nil || rEOF.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected not vulnerable on handshake EOF, got err=%v status=%s", err, rEOF.Vulnerable)
		}

		// Non-closed read error during handshake -> Error.
		rNet := CCSInjection{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{ReadErr: testutil.NonTimeoutNetErr{}}, nil
			},
		}
		if err := rNet.CheckWithProfile(context.Background(), profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); err == nil || rNet.Vulnerable != result.Error {
			t.Fatalf("expected error on non-closed handshake error, got err=%v status=%s", err, rNet.Vulnerable)
		}
	})

	t.Run("runCCSStepMachine all branches", func(t *testing.T) {
		t.Parallel()

		warnAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelWarning, alertUnexpectedMessage})
		fatalAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, alertUnexpectedMessage})
		ctx := context.Background()
		boom := errors.New("boom")

		// CCS #1 write error.
		if _, err := runCCSStepMachine(ctx, &testutil.StubConn{WriteErr: boom}, ftls.VersionTLS12); !errors.Is(err, boom) {
			t.Fatalf("expected CCS1 write error, got %v", err)
		}

		// SetReadDeadline error after CCS #1.
		if _, err := runCCSStepMachine(ctx, &testutil.StubConn{SetReadDeadlineErr: boom}, ftls.VersionTLS12); !errors.Is(err, boom) {
			t.Fatalf("expected CCS1 read deadline error, got %v", err)
		}

		// ResetReadDeadline error after CCS #1 timeout.
		cResetErr := &ccsScriptConn{
			StubConn:      testutil.StubConn{ReadErr: testutil.TimeoutErr{}},
			failReadDlAt:  2,
			failReadDlErr: boom,
		}
		if _, err := runCCSStepMachine(ctx, cResetErr, ftls.VersionTLS12); !errors.Is(err, boom) {
			t.Fatalf("expected ResetReadDeadline error, got %v", err)
		}

		// CCS #2 write closed after CCS #1 timeout -> Vulnerable.
		cWr2Timeout := &ccsScriptConn{
			StubConn:     testutil.StubConn{Chunks: []testutil.ReadChunk{{Err: testutil.TimeoutErr{}}}},
			failWriteAt:  2,
			failWriteErr: io.EOF,
		}
		if got, err := runCCSStepMachine(ctx, cWr2Timeout, ftls.VersionTLS12); err != nil || got != result.Vulnerable {
			t.Fatalf("expected vulnerable on closed CCS2 write after timeout, got (%s, %v)", got, err)
		}

		// CCS #2 write closed after CCS #1 warning -> NotVulnerable.
		cWr2Warn := &ccsScriptConn{
			StubConn:     testutil.StubConn{Data: warnAlert},
			failWriteAt:  2,
			failWriteErr: io.EOF,
		}
		if got, err := runCCSStepMachine(ctx, cWr2Warn, ftls.VersionTLS12); err != nil || got != result.NotVulnerable {
			t.Fatalf("expected not vulnerable on closed CCS2 write after warning, got (%s, %v)", got, err)
		}

		// CCS #2 non-closed write error -> Error (not a vulnerability signal).
		cWr2Other := &ccsScriptConn{
			StubConn:     testutil.StubConn{Data: warnAlert},
			failWriteAt:  2,
			failWriteErr: boom,
		}
		if got, err := runCCSStepMachine(ctx, cWr2Other, ftls.VersionTLS12); !errors.Is(err, boom) || got != result.Error {
			t.Fatalf("expected error on non-closed CCS2 write error, got (%s, %v)", got, err)
		}

		// Non-timeout, non-closed read error after CCS #1 -> Error.
		cRd1Other := &testutil.StubConn{ReadErr: boom}
		if got, err := runCCSStepMachine(ctx, cRd1Other, ftls.VersionTLS12); !errors.Is(err, boom) || got != result.Error {
			t.Fatalf("expected error on non-timeout CCS1 read error, got (%s, %v)", got, err)
		}

		// Expired context must never be reported as vulnerable.
		expired, cancelExpired := context.WithCancel(context.Background())
		cancelExpired()
		cRd2Expired := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Err: testutil.TimeoutErr{}}, {Err: testutil.TimeoutErr{}}}}
		if got, err := runCCSStepMachine(expired, cRd2Expired, ftls.VersionTLS12); !errors.Is(err, context.Canceled) || got != result.Error {
			t.Fatalf("expected error on cancelled context, got (%s, %v)", got, err)
		}

		// SetReadDeadline error after CCS #2.
		cDl3Err := &ccsScriptConn{
			StubConn:      testutil.StubConn{Data: warnAlert},
			failReadDlAt:  3,
			failReadDlErr: boom,
		}
		if _, err := runCCSStepMachine(ctx, cDl3Err, ftls.VersionTLS12); !errors.Is(err, boom) {
			t.Fatalf("expected CCS2 read deadline error, got %v", err)
		}

		// CCS #2 read closed after CCS #1 timeout -> Vulnerable.
		cRd2ClosedTimeout := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Err: testutil.TimeoutErr{}}, {Err: io.EOF}}}
		if got, err := runCCSStepMachine(ctx, cRd2ClosedTimeout, ftls.VersionTLS12); err != nil || got != result.Vulnerable {
			t.Fatalf("expected vulnerable on CCS2 EOF after timeout, got (%s, %v)", got, err)
		}

		// CCS #2 read closed after CCS #1 warning -> NotVulnerable.
		cRd2ClosedWarn := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: warnAlert}, {Err: io.EOF}}}
		if got, err := runCCSStepMachine(ctx, cRd2ClosedWarn, ftls.VersionTLS12); err != nil || got != result.NotVulnerable {
			t.Fatalf("expected not vulnerable on CCS2 EOF after warning, got (%s, %v)", got, err)
		}

		// CCS #2 read timeout after CCS #1 timeout -> Vulnerable.
		cRd2Timeout := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Err: testutil.TimeoutErr{}}, {Err: testutil.TimeoutErr{}}}}
		if got, err := runCCSStepMachine(ctx, cRd2Timeout, ftls.VersionTLS12); err != nil || got != result.Vulnerable {
			t.Fatalf("expected vulnerable on CCS2 timeout, got (%s, %v)", got, err)
		}

		// CCS #2 fatal alert after CCS #1 timeout -> Vulnerable.
		cRd2FatalTimeout := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Err: testutil.TimeoutErr{}}, {Data: fatalAlert}}}
		if got, err := runCCSStepMachine(ctx, cRd2FatalTimeout, ftls.VersionTLS12); err != nil || got != result.Vulnerable {
			t.Fatalf("expected vulnerable on CCS2 fatal alert after timeout, got (%s, %v)", got, err)
		}

		// CCS #2 warning alert after CCS #1 warning -> Vulnerable.
		cRd2Warn := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: warnAlert}, {Data: warnAlert}}}
		if got, err := runCCSStepMachine(ctx, cRd2Warn, ftls.VersionTLS12); err != nil || got != result.Vulnerable {
			t.Fatalf("expected vulnerable on CCS2 warning alert, got (%s, %v)", got, err)
		}
	})
}

func TestCheckWithProfileCanceledAndTimeoutWiring(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var ccs CCSInjection
	if err := ccs.CheckWithProfile(ctx, profileForVersion("example.com", "443", ftls.VersionTLS12, nil)); !errors.Is(err, context.Canceled) || ccs.Status() != result.Error {
		t.Fatalf("expected context.Canceled, got err=%v status=%s", err, ccs.Status())
	}

	want := 250 * time.Millisecond
	var hasDeadline bool
	var remaining time.Duration
	withTimeout := CCSInjection{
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

	// Timeout > 0 alone triggers fallback Profiler creation without panic.
	fallback := CCSInjection{Timeout: 50 * time.Millisecond}
	if fallback.profileBuilderFunc() == nil {
		t.Fatal("expected non-nil fallback profile builder")
	}
}
