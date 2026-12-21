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
		r := CCSInjection{
			ProfileBuilder: func(context.Context, string, string) (*tlsprofile.Profile, error) {
				return nil, buildErr
			},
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
