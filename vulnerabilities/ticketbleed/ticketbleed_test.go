package ticketbleed

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	data []byte
	pos  int
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}

	n := copy(p, c.data[c.pos:])
	c.pos += n

	return n, nil
}

func (c *stubConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *stubConn) Close() error                     { return nil }
func (c *stubConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(time.Time) error      { return nil }
func (c *stubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *stubConn) SetWriteDeadline(time.Time) error { return nil }

func buildRecord(recType uint8, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = recType
	binary.BigEndian.PutUint16(rec[1:3], ftls.VersionTLS12)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)

	return rec
}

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

func TestCheckDelegatesToProbeFunc(t *testing.T) {
	old := probeFunc
	t.Cleanup(func() { probeFunc = old })

	t.Run("vulnerable", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (bool, error) { return true, nil }
		var tb Ticketbleed
		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != vulnerable {
			t.Fatalf("expected %s, got %s", vulnerable, tb.Vulnerable)
		}
	})

	t.Run("not vulnerable", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (bool, error) { return false, nil }
		var tb Ticketbleed
		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != notVulnerable {
			t.Fatalf("expected %s, got %s", notVulnerable, tb.Vulnerable)
		}
	})

	t.Run("error", func(t *testing.T) {
		probeFunc = func(context.Context, string, string) (bool, error) { return false, errors.New("boom") }
		var tb Ticketbleed
		if err := tb.Check("example.com", "443"); err == nil {
			t.Fatal("expected error")
		}
		if tb.Vulnerable != testFailed {
			t.Fatalf("expected %s, got %s", testFailed, tb.Vulnerable)
		}
	})
}

func TestIsLeakedSessionID(t *testing.T) {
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
	ticket := []byte("fragmented-ticket-bytes")
	body := make([]byte, 6+len(ticket))
	binary.BigEndian.PutUint32(body[0:4], 600)
	binary.BigEndian.PutUint16(body[4:6], uint16(len(ticket)))
	copy(body[6:], ticket)

	nst := make([]byte, 4+len(body))
	nst[0] = ftls.TypeNewSessionTicket
	nst[3] = byte(len(body))
	copy(nst[4:], body)

	rec1 := buildRecord(recordTypeHandshake, nst[:10])
	rec2 := buildRecord(recordTypeHandshake, nst[10:])
	ccs := buildRecord(recordTypeChangeCipherSpec, []byte{0x01})

	tap := &ticketTapConn{Conn: &stubConn{data: append(append(rec1, rec2...), ccs...)}}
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
	t.Run("resumed with 32-byte leaked session ID", func(t *testing.T) {
		sid := make([]byte, 32)
		sid[0] = 0x01
		sid[5] = 0x42
		data := append(
			buildRecord(recordTypeHandshake, buildServerHello(t, sid)),
			buildRecord(recordTypeChangeCipherSpec, []byte{0x01})...,
		)

		got, sawCert, err := readResumptionResponse(&stubConn{data: data})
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
		sid := make([]byte, 32)
		sid[0] = 0x01
		sid[5] = 0x42
		cert := []byte{ftls.TypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00}
		data := append(
			buildRecord(recordTypeHandshake, buildServerHello(t, sid)),
			buildRecord(recordTypeHandshake, cert)...,
		)

		_, sawCert, err := readResumptionResponse(&stubConn{data: data})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !sawCert {
			t.Fatal("expected sawCert=true")
		}
	})
}

func TestServerNameFromHostIPv6(t *testing.T) {
	if got := serverNameFromHost("::1"); got != "" {
		t.Fatalf("expected empty SNI for IPv6, got %q", got)
	}

	if got := serverNameFromHost("example.com"); got != "example.com" {
		t.Fatalf("expected example.com, got %q", got)
	}
}
