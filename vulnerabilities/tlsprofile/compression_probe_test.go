package tlsprofile

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

func buildServerHelloRecord(t *testing.T, suite uint16, compressionMethod uint8) []byte {
	t.Helper()

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       suite,
		CompressionMethod: compressionMethod,
	}

	msg, err := sh.Marshal()
	if err != nil {
		t.Fatalf("failed to marshal ServerHello: %v", err)
	}

	return testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, msg)
}

func TestProbeCompressionSupport(t *testing.T) {
	t.Parallel()

	t.Run("skips SSLv2 and TLS 1.3", func(t *testing.T) {
		t.Parallel()

		p := NewProfiler()
		for _, ver := range []uint16{ftls.VersionSSL20, ftls.VersionTLS13} {
			got, err := p.probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ver)
			if err != nil {
				t.Fatalf("unexpected error for version 0x%04x: %v", ver, err)
			}

			if got {
				t.Fatalf("expected false for version 0x%04x", ver)
			}
		}
	})

	t.Run("compression negotiated", func(t *testing.T) {
		t.Parallel()

		rec := buildServerHelloRecord(t, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ftls.CompressionDeflate)
		p := &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: rec, Err: io.EOF}}}, nil
			},
		}

		got, err := p.probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got {
			t.Fatal("expected compression supported=true")
		}
	})

	t.Run("null compression negotiated", func(t *testing.T) {
		t.Parallel()

		rec := buildServerHelloRecord(t, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ftls.CompressionNone)
		p := &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: rec, Err: io.EOF}}}, nil
			},
		}

		got, err := p.probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got {
			t.Fatal("expected compression supported=false")
		}
	})

	t.Run("alert returns tlsAlertError", func(t *testing.T) {
		t.Parallel()

		alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
		p := &Profiler{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: alert, Err: io.EOF}}}, nil
			},
		}

		_, err := p.probeCompressionSupport(context.Background(), time.Second, "example.com", "443", ftls.VersionTLS12)
		if err == nil || !isProtocolResponseError(err) {
			t.Fatalf("expected tlsAlertError, got %v", err)
		}
	})
}

func TestBuildCompressionClientHelloVersionAndOrder(t *testing.T) {
	t.Parallel()

	if compressionProbeMethods[0] != ftls.CompressionDeflate {
		t.Fatalf("expected DEFLATE offered before Null, got %v", compressionProbeMethods)
	}

	if compressionProbeMethods[len(compressionProbeMethods)-1] != ftls.CompressionNone {
		t.Fatalf("expected Null offered last, got %v", compressionProbeMethods)
	}

	suites := compressionProbeCipherSuites(ftls.VersionTLS12)
	if !slices.Contains(suites, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) {
		t.Fatal("expected modern AEAD suite in TLS 1.2 compression probe")
	}

	ssl3Rec, err := buildCompressionClientHello(ftls.VersionSSL30, "example.com")
	if err != nil {
		t.Fatalf("unexpected SSLv3 ClientHello error: %v", err)
	}

	if binary.BigEndian.Uint16(ssl3Rec[1:3]) != ftls.VersionSSL30 {
		t.Fatalf("expected SSLv3 record version 0x0300, got 0x%04x", binary.BigEndian.Uint16(ssl3Rec[1:3]))
	}

	tls10Rec, err := buildCompressionClientHello(ftls.VersionTLS10, "example.com")
	if err != nil {
		t.Fatalf("unexpected TLS 1.0 ClientHello error: %v", err)
	}

	if binary.BigEndian.Uint16(tls10Rec[1:3]) != ftls.VersionTLS10 {
		t.Fatalf("expected TLS 1.0 record version 0x0301, got 0x%04x", binary.BigEndian.Uint16(tls10Rec[1:3]))
	}
}

func TestParseDHPrimeBits(t *testing.T) {
	t.Parallel()

	p512 := make([]byte, 64)
	p512[0] = 0x80
	ske := make([]byte, 2+len(p512)+4)
	binary.BigEndian.PutUint16(ske[:2], uint16(len(p512)))
	copy(ske[2:], p512)

	if got := parseDHPrimeBits(ske); got != 512 {
		t.Fatalf("expected 512 bits, got %d", got)
	}

	if got := parseDHPrimeBits([]byte{0x00}); got != 0 {
		t.Fatalf("expected 0 for short input, got %d", got)
	}
}

func TestReadRawHandshakeResponseExtractsDHPrimeBits(t *testing.T) {
	t.Parallel()

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
		CompressionMethod: ftls.CompressionNone,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	p768 := make([]byte, 96)
	p768[0] = 0x80
	skeBody := make([]byte, 2+len(p768)+2)
	binary.BigEndian.PutUint16(skeBody[:2], uint16(len(p768)))
	copy(skeBody[2:], p768)
	skeMsg := make([]byte, 4+len(skeBody))
	skeMsg[0] = ftls.TypeServerKeyExchange
	skeMsg[3] = byte(len(skeBody))
	copy(skeMsg[4:], skeBody)

	doneMsg := []byte{ftls.TypeServerHelloDone, 0x00, 0x00, 0x00}
	combined := append(append(shBytes, skeMsg...), doneMsg...)

	rec1 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, combined[:40])
	rec2 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, combined[40:])

	conn := &testutil.StubConn{Chunks: []testutil.ReadChunk{{Data: append(rec1, rec2...)}}}
	res, err := readRawHandshakeResponse(conn)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if res.DHPrimeBits != 768 {
		t.Fatalf("expected DHPrimeBits=768, got %d", res.DHPrimeBits)
	}
}
