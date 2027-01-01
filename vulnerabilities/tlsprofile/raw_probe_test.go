package tlsprofile

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

func buildSSLv2ServerHelloRecord(sessionIDHit uint8, ciphers []uint32) []byte {
	cert := []byte{0x01, 0x02, 0x03, 0x04}
	connID := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	cipherBytes := make([]byte, 0, len(ciphers)*3)
	for _, c := range ciphers {
		cipherBytes = append(cipherBytes, byte(c>>16), byte(c>>8), byte(c))
	}

	payload := make([]byte, 0, 11+len(cert)+len(cipherBytes)+len(connID))
	payload = append(payload, 0x04, sessionIDHit, 0x01, 0x00, 0x02)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(cert)))
	payload = append(payload, lenBuf[:]...)
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(cipherBytes)))
	payload = append(payload, lenBuf[:]...)
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(connID)))
	payload = append(payload, lenBuf[:]...)
	payload = append(payload, cert...)
	payload = append(payload, cipherBytes...)
	payload = append(payload, connID...)

	rec := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(rec[:2], sslv2RecordHighBit|uint16(len(payload)))
	copy(rec[2:], payload)

	return rec
}

func TestPerformRawSSLv2HandshakeAndResponseParsing(t *testing.T) {
	t.Parallel()

	t.Run("valid sslv2 server hello", func(t *testing.T) {
		t.Parallel()

		rec := buildSSLv2ServerHelloRecord(0, []uint32{ftls.SSL2_RC4_128_WITH_MD5})
		p := &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: rec}, nil
			},
		}

		res, err := p.performRawSSLv2HandshakeDefault(context.Background(), time.Second, "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Protocol != ftls.VersionSSL20 || len(res.Ciphers) != 1 || res.Ciphers[0] != ftls.SSL2_RC4_128_WITH_MD5 {
			t.Fatalf("unexpected SSLv2 result: %+v", res)
		}
	})

	t.Run("error paths", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial boom")
		p := &Profiler{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, dialErr },
		}
		if _, err := p.performRawSSLv2HandshakeDefault(context.Background(), time.Second, "example.com", "443"); !errors.Is(err, dialErr) {
			t.Fatalf("expected dial error, got %v", err)
		}

		stlsErr := errors.New("starttls boom")
		p = &Profiler{
			StartTLS:    func(context.Context, net.Conn, string) error { return stlsErr },
			DialContext: func(context.Context, string, string) (net.Conn, error) { return &testutil.StubConn{}, nil },
		}
		if _, err := p.performRawSSLv2HandshakeDefault(context.Background(), time.Second, "example.com", "443"); !errors.Is(err, stlsErr) {
			t.Fatalf("expected starttls error, got %v", err)
		}

		dlErr := errors.New("deadline boom")
		p = &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
			},
		}
		if _, err := p.performRawSSLv2HandshakeDefault(context.Background(), time.Second, "example.com", "443"); !errors.Is(err, dlErr) {
			t.Fatalf("expected deadline error, got %v", err)
		}

		wrErr := errors.New("write boom")
		p = &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{WriteErr: wrErr}, nil
			},
		}
		if _, err := p.performRawSSLv2HandshakeDefault(context.Background(), time.Second, "example.com", "443"); !errors.Is(err, wrErr) {
			t.Fatalf("expected write error, got %v", err)
		}
	})

	t.Run("readRawSSLv2Response edge cases", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name      string
			data      []byte
			readErr   error
			wantAlert bool
		}{
			{name: "header eof", readErr: io.EOF},
			{name: "tls alert", data: []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}, wantAlert: true},
			{name: "malformed tls alert", data: []byte{0x15, 0x03, 0x03, 0x00, 0x01, 0x02, 0x00}},
			{name: "invalid header", data: []byte{0x16, 0x03}},
			{name: "zero length", data: []byte{0x80, 0x00}},
			{name: "truncated body", data: []byte{0x80, 0x10, 0x04, 0x00}},
			{name: "malformed payload", data: []byte{0x80, 0x02, 0x04, 0x00}},
			{name: "session id hit", data: buildSSLv2ServerHelloRecord(1, []uint32{ftls.SSL2_RC4_128_WITH_MD5})},
			{name: "no cipher suites", data: buildSSLv2ServerHelloRecord(0, nil)},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				_, err := readRawSSLv2Response(&testutil.StubConn{Data: tc.data, ReadErr: tc.readErr})
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
				if tc.wantAlert {
					var rawAlert *tlsAlertError
					if !errors.As(err, &rawAlert) {
						t.Fatalf("expected *tlsAlertError, got %T: %v", err, err)
					}
				}
			})
		}
	})
}

func TestPerformRawTLSHandshakeEdgeCases(t *testing.T) {
	t.Parallel()

	t.Run("buildRawClientHelloRecord all versions with defaults", func(t *testing.T) {
		t.Parallel()

		for _, ver := range []uint16{ftls.VersionSSL30, ftls.VersionTLS10, ftls.VersionTLS11, ftls.VersionTLS12, ftls.VersionTLS13} {
			rec, err := buildRawClientHelloRecord(ver, "example.com", nil, nil)
			if err != nil {
				t.Fatalf("version 0x%04x failed: %v", ver, err)
			}
			if rec[0] != tlsutil.RecordTypeHandshake {
				t.Fatalf("version 0x%04x unexpected record type 0x%02x", ver, rec[0])
			}
		}
	})

	t.Run("handshake error paths", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial boom")
		p := &Profiler{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, dialErr },
		}
		if _, err := p.performRawTLSHandshakeDefault(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, nil, nil); !errors.Is(err, dialErr) {
			t.Fatalf("expected dial error, got %v", err)
		}

		stlsErr := errors.New("starttls boom")
		p = &Profiler{
			StartTLS:    func(context.Context, net.Conn, string) error { return stlsErr },
			DialContext: func(context.Context, string, string) (net.Conn, error) { return &testutil.StubConn{}, nil },
		}
		if _, err := p.performRawTLSHandshakeDefault(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, nil, nil); !errors.Is(err, stlsErr) {
			t.Fatalf("expected starttls error, got %v", err)
		}

		dlErr := errors.New("deadline boom")
		p = &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
			},
		}
		if _, err := p.performRawTLSHandshakeDefault(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, nil, nil); !errors.Is(err, dlErr) {
			t.Fatalf("expected deadline error, got %v", err)
		}

		wrErr := errors.New("write boom")
		p = &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{WriteErr: wrErr}, nil
			},
		}
		if _, err := p.performRawTLSHandshakeDefault(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12, nil, nil); !errors.Is(err, wrErr) {
			t.Fatalf("expected write error, got %v", err)
		}
	})

	t.Run("readRawHandshakeResponse branches", func(t *testing.T) {
		t.Parallel()

		dheSH := &ftls.ServerHelloMsg{
			Vers:              ftls.VersionTLS12,
			Random:            make([]byte, 32),
			CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
			CompressionMethod: ftls.CompressionNone,
		}
		dheSHBytes, err := dheSH.Marshal()
		if err != nil {
			t.Fatalf("marshal ServerHello: %v", err)
		}
		dheRec := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, dheSHBytes)

		// Benign EOF after DHE ServerHello returns partial result.
		res, err := readRawHandshakeResponse(&testutil.StubConn{Data: dheRec})
		if err != nil || res.Cipher != ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA {
			t.Fatalf("expected partial DHE result, got (%+v, %v)", res, err)
		}

		// Warning alert after DHE ServerHello is skipped, non-handshake record skipped, then ServerHelloDone finishes.
		warnAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelWarning, 0})
		ccs := testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})
		done := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, []byte{ftls.TypeServerHelloDone, 0, 0, 0})
		stream := append(append(append(dheRec, warnAlert...), ccs...), done...)
		res, err = readRawHandshakeResponse(&testutil.StubConn{Data: stream})
		if err != nil || res.Protocol != ftls.VersionTLS12 {
			t.Fatalf("expected success after warning alert and CCS, got (%+v, %v)", res, err)
		}

		// Malformed alert after ServerHello returns partial result.
		badAlert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{0x02})
		res, err = readRawHandshakeResponse(&testutil.StubConn{Data: append(append([]byte(nil), dheRec...), badAlert...)})
		if err != nil || res == nil {
			t.Fatalf("expected partial result on malformed trailing alert, got (%+v, %v)", res, err)
		}

		// Malformed alert before ServerHello returns error.
		if _, err := readRawHandshakeResponse(&testutil.StubConn{Data: badAlert}); err == nil {
			t.Fatal("expected error for malformed alert before ServerHello")
		}

		// Read error before ServerHello returns error.
		if _, err := readRawHandshakeResponse(&testutil.StubConn{ReadErr: io.EOF}); err == nil {
			t.Fatal("expected EOF error before ServerHello")
		}

		// Malformed ServerHello unmarshal fails.
		badSH := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, []byte{ftls.TypeServerHello, 0, 0, 2, 0, 0})
		if _, err := readRawHandshakeResponse(&testutil.StubConn{Data: badSH}); err == nil {
			t.Fatal("expected ServerHello unmarshal error")
		}

		// ServerHelloDone before ServerHello fails.
		if _, err := readRawHandshakeResponse(&testutil.StubConn{Data: done}); err == nil {
			t.Fatal("expected error for ServerHelloDone before ServerHello")
		}

		// TLS 1.3 SupportedVersion overrides Vers.
		sh13 := &ftls.ServerHelloMsg{
			Vers:              ftls.VersionTLS12,
			Random:            make([]byte, 32),
			CipherSuite:       ftls.TLS_AES_128_GCM_SHA256,
			CompressionMethod: ftls.CompressionNone,
			SupportedVersion:  ftls.VersionTLS13,
		}
		sh13Bytes, err := sh13.Marshal()
		if err != nil {
			t.Fatalf("marshal TLS 1.3 ServerHello: %v", err)
		}
		res, err = readRawHandshakeResponse(&testutil.StubConn{Data: testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, sh13Bytes)})
		if err != nil || res.Protocol != ftls.VersionTLS13 {
			t.Fatalf("expected TLS 1.3 protocol override, got (%+v, %v)", res, err)
		}

		// Non-DHE SSLv3 ServerHello + Certificate captures LeafCertificate.
		ssl3SH := &ftls.ServerHelloMsg{
			Vers:              ftls.VersionSSL30,
			Random:            make([]byte, 32),
			CipherSuite:       ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
			CompressionMethod: ftls.CompressionNone,
		}
		ssl3SHBytes, err := ssl3SH.Marshal()
		if err != nil {
			t.Fatalf("marshal SSLv3 ServerHello: %v", err)
		}
		certDER := testutil.GenerateSelfSignedCert(t).Certificate[0]
		listLen := 3 + len(certDER)
		certBody := make([]byte, 6+len(certDER))
		certBody[0], certBody[1], certBody[2] = byte(listLen>>16), byte(listLen>>8), byte(listLen)
		certBody[3], certBody[4], certBody[5] = byte(len(certDER)>>16), byte(len(certDER)>>8), byte(len(certDER))
		copy(certBody[6:], certDER)
		certMsg := make([]byte, 4+len(certBody))
		certMsg[0] = ftls.TypeCertificate
		certMsg[1], certMsg[2], certMsg[3] = byte(len(certBody)>>16), byte(len(certBody)>>8), byte(len(certBody))
		copy(certMsg[4:], certBody)
		ssl3Stream := append(
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionSSL30, ssl3SHBytes),
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionSSL30, certMsg)...,
		)
		res, err = readRawHandshakeResponse(&testutil.StubConn{Data: ssl3Stream})
		if err != nil || res.Protocol != ftls.VersionSSL30 || res.LeafCertificate == nil {
			t.Fatalf("expected SSLv3 result with LeafCertificate, got (%+v, %v)", res, err)
		}
	})

	t.Run("alerts and helpers", func(t *testing.T) {
		t.Parallel()

		if got := (&tlsAlertError{Level: 2, Description: 0x28}).Error(); !strings.Contains(got, "0x28") {
			t.Fatalf("unexpected known alert string: %q", got)
		}
		if got := (&tlsAlertError{Level: 2, Description: 0xff}).Error(); !strings.Contains(got, "unknown") {
			t.Fatalf("unexpected unknown alert string: %q", got)
		}

		if parseDHPrimeBits([]byte{0x00, 0x00, 0x01}) != 0 {
			t.Fatal("expected 0 for zero-length DH prime")
		}
		if parseDHPrimeBits([]byte{0x01, 0x00, 0x01}) != 0 {
			t.Fatal("expected 0 for truncated DH prime")
		}

		if isProtocolResponseError(nil) {
			t.Fatal("expected false for nil error")
		}
		if !isProtocolResponseError(tls.AlertError(40)) {
			t.Fatal("expected true for tls.AlertError")
		}
		if !isProtocolResponseError(&tlsAlertError{Level: 2, Description: 40}) {
			t.Fatal("expected true for *tlsAlertError")
		}
		if !isProtocolResponseError(&ftls.SSLv2Error{Code: 1}) {
			t.Fatal("expected true for *ftls.SSLv2Error")
		}
		if isProtocolResponseError(errors.New("plain")) {
			t.Fatal("expected false for plain error")
		}
	})
}

func TestIsDHESuite(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		suite uint16
		want  bool
	}{
		{name: "dhe rsa", suite: ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, want: true},
		{name: "dhe dss", suite: ftls.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256, want: true},
		{name: "dh anon", suite: ftls.TLS_DH_anon_WITH_RC4_128_MD5, want: true},
		{name: "static dh rsa", suite: ftls.TLS_DH_RSA_WITH_AES_128_CBC_SHA, want: true},
		{name: "static dh dss", suite: ftls.TLS_DH_DSS_WITH_AES_128_GCM_SHA256, want: true},
		{name: "dhe psk excluded", suite: ftls.TLS_DHE_PSK_WITH_AES_128_GCM_SHA256, want: false},
		{name: "ecdhe rsa excluded", suite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, want: false},
		{name: "rsa excluded", suite: ftls.TLS_RSA_WITH_AES_128_CBC_SHA, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := isDHESuite(tc.suite); got != tc.want {
				t.Fatalf("isDHESuite(0x%04x) = %v, want %v", tc.suite, got, tc.want)
			}
		})
	}
}
