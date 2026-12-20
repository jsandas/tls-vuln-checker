package ticketbleed

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/internal/result"
	"github.com/jsandas/tls-vuln-checker/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/internal/tlsutil"
)

func buildServerHello(t *testing.T, sessionID []byte) []byte {
	t.Helper()

	sh := &ftls.ServerHelloMsg{
		Vers:              ftls.VersionTLS12,
		Random:            make([]byte, 32),
		SessionId:         sessionID,
		CipherSuite:       ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		CompressionMethod: ftls.CompressionNone,
	}

	raw, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}

	return raw
}

func TestCheckDelegatesToProbe(t *testing.T) {
	t.Parallel()

	t.Run("vulnerable", func(t *testing.T) {
		t.Parallel()

		tb := Ticketbleed{
			probe: func(context.Context, string, string) (bool, error) { return true, nil },
		}
		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != result.Vulnerable {
			t.Fatalf("expected %s, got %s", result.Vulnerable, tb.Vulnerable)
		}
	})

	t.Run("not vulnerable", func(t *testing.T) {
		t.Parallel()

		tb := Ticketbleed{
			probe: func(context.Context, string, string) (bool, error) { return false, nil },
		}
		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected %s, got %s", result.NotVulnerable, tb.Vulnerable)
		}
	})

	t.Run("error", func(t *testing.T) {
		t.Parallel()

		tb := Ticketbleed{
			probe: func(context.Context, string, string) (bool, error) { return false, errors.New("boom") },
		}
		if err := tb.Check("example.com", "443"); err == nil {
			t.Fatal("expected error")
		}
		if tb.Vulnerable != result.Error {
			t.Fatalf("expected %s, got %s", result.Error, tb.Vulnerable)
		}
	})
}

func TestIsLeakedSessionID(t *testing.T) {
	t.Parallel()

	leaked := make([]byte, 32)
	leaked[0] = 0x01
	leaked[1] = 0xde
	leaked[2] = 0xad

	if !isLeakedSessionID(leaked, 0x01, false) {
		t.Fatal("expected leaked 32-byte session ID to be flagged")
	}

	if isLeakedSessionID(leaked, 0x01, true) {
		t.Fatal("expected full handshake with Certificate not to be flagged")
	}

	if isLeakedSessionID([]byte{0x01}, 0x01, false) {
		t.Fatal("expected 1-byte echoed session ID not to be flagged")
	}

	zeroPadded := make([]byte, 32)
	zeroPadded[0] = 0x01
	if isLeakedSessionID(zeroPadded, 0x01, false) {
		t.Fatal("expected all-zero trailing bytes not to be flagged")
	}

	if isLeakedSessionID(leaked, 0x02, false) {
		t.Fatal("expected mismatched first byte not to be flagged")
	}
}

func TestParseNewSessionTicket(t *testing.T) {
	t.Parallel()

	ticket := []byte("f5-bigip-session-ticket")
	body := make([]byte, 6+len(ticket))
	binary.BigEndian.PutUint32(body[0:4], 300)
	binary.BigEndian.PutUint16(body[4:6], uint16(len(ticket)))
	copy(body[6:], ticket)

	got := parseNewSessionTicket(body)
	if !bytes.Equal(got, ticket) {
		t.Fatalf("expected ticket %q, got %q", ticket, got)
	}

	if parseNewSessionTicket([]byte{0x00, 0x01}) != nil {
		t.Fatal("expected nil for truncated ticket")
	}
}

func TestTicketTapConnReassemblesFragmentedTicket(t *testing.T) {
	t.Parallel()

	ticket := []byte("fragmented-ticket-bytes")
	body := make([]byte, 6+len(ticket))
	binary.BigEndian.PutUint32(body[0:4], 600)
	binary.BigEndian.PutUint16(body[4:6], uint16(len(ticket)))
	copy(body[6:], ticket)

	nst := make([]byte, 4+len(body))
	nst[0] = ftls.TypeNewSessionTicket
	nst[3] = byte(len(body))
	copy(nst[4:], body)

	rec1 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, nst[:10])
	rec2 := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, nst[10:])
	ccs := testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})

	tap := &ticketTapConn{Conn: &testutil.StubConn{Data: append(append(rec1, rec2...), ccs...)}}
	buf := make([]byte, 128)
	for {
		_, err := tap.Read(buf)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("unexpected read error: %v", err)
		}
	}

	if !bytes.Equal(tap.ticket, ticket) {
		t.Fatalf("expected reassembled ticket %q, got %q", ticket, tap.ticket)
	}

	if !tap.serverEncrypted {
		t.Fatal("expected serverEncrypted=true after ChangeCipherSpec")
	}
}

func TestReadResumptionResponse(t *testing.T) {
	t.Parallel()

	t.Run("resumed with 32-byte leaked session ID", func(t *testing.T) {
		t.Parallel()

		sid := make([]byte, 32)
		sid[0] = 0x01
		sid[5] = 0x42
		data := append(
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})...,
		)

		got, sawCert, err := readResumptionResponse(&testutil.StubConn{Data: data})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if sawCert {
			t.Fatal("expected sawCert=false")
		}
		if !bytes.Equal(got, sid) {
			t.Fatalf("expected session ID %x, got %x", sid, got)
		}
	})

	t.Run("full handshake sets sawCertificate", func(t *testing.T) {
		t.Parallel()

		sid := make([]byte, 32)
		sid[0] = 0x01
		sid[5] = 0x42
		cert := []byte{ftls.TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		data := append(
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, cert)...,
		)

		_, sawCert, err := readResumptionResponse(&testutil.StubConn{Data: data})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sawCert {
			t.Fatal("expected sawCert=true")
		}
	})
}
