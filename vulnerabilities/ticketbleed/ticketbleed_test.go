package ticketbleed

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls/dhetest"
	"github.com/jsandas/tls-vuln-checker/v2/internal/testutil"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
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

	t.Run("alert before server hello errors", func(t *testing.T) {
		t.Parallel()

		alert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})
		if _, _, err := readResumptionResponse(&testutil.StubConn{Data: alert}); err == nil {
			t.Fatal("expected alert error")
		}
	})

	t.Run("alert after server hello returns echoed id", func(t *testing.T) {
		t.Parallel()

		sid := make([]byte, 32)
		sid[0] = 0x01
		sid[3] = 0xaa
		data := append(
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 20})...,
		)
		got, sawCert, err := readResumptionResponse(&testutil.StubConn{Data: data})
		if err != nil || sawCert || !bytes.Equal(got, sid) {
			t.Fatalf("unexpected result: sid=%x sawCert=%v err=%v", got, sawCert, err)
		}
	})

	t.Run("benign EOF after server hello returns echoed id", func(t *testing.T) {
		t.Parallel()

		sid := []byte{0x01}
		data := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid))
		got, _, err := readResumptionResponse(&testutil.StubConn{Data: data})
		if err != nil || !bytes.Equal(got, sid) {
			t.Fatalf("unexpected result: sid=%x err=%v", got, err)
		}
	})

	t.Run("server hello done returns echoed id", func(t *testing.T) {
		t.Parallel()

		sid := []byte{0x01}
		shd := []byte{ftls.TypeServerHelloDone, 0, 0, 0}
		data := append(
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
			testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shd)...,
		)
		got, sawCert, err := readResumptionResponse(&testutil.StubConn{Data: data})
		if err != nil || sawCert || !bytes.Equal(got, sid) {
			t.Fatalf("unexpected result: sid=%x sawCert=%v err=%v", got, sawCert, err)
		}
	})

	t.Run("read error before server hello and malformed server hello", func(t *testing.T) {
		t.Parallel()

		if _, _, err := readResumptionResponse(&testutil.StubConn{ReadErr: io.EOF}); err == nil {
			t.Fatal("expected EOF error")
		}

		badSH := testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, []byte{ftls.TypeServerHello, 0, 0, 2, 0, 0})
		if _, _, err := readResumptionResponse(&testutil.StubConn{Data: badSH}); err == nil {
			t.Fatal("expected unmarshal error")
		}
	})
}

func TestProbeTicketbleedEndToEnd(t *testing.T) {
	t.Parallel()

	cert := testutil.GenerateSelfSignedCert(t)
	serveTicketHandshake := func(disableTickets bool) net.Conn {
		clientConn, serverConn := net.Pipe()
		go func() {
			defer serverConn.Close()
			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
			srv := tls.Server(serverConn, &tls.Config{
				Certificates:           []tls.Certificate{cert},
				MinVersion:             tls.VersionTLS12,
				MaxVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: disableTickets,
			})
			_ = srv.Handshake()
		}()

		return clientConn
	}

	t.Run("vulnerable across two resumptions", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		tb := Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				switch dials.Add(1) {
				case 1:
					return serveTicketHandshake(false), nil
				case 2:
					sid := make([]byte, 32)
					sid[0], sid[1], sid[2] = 0x01, 0xde, 0xad
					data := append(
						testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
						testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})...,
					)

					return &testutil.StubConn{Data: data}, nil
				default:
					sid := make([]byte, 32)
					sid[0], sid[1], sid[2] = 0x02, 0xbe, 0xef
					data := append(
						testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
						testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})...,
					)

					return &testutil.StubConn{Data: data}, nil
				}
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := tb.CheckContext(ctx, "example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != result.Vulnerable {
			t.Fatalf("expected %s, got %s", result.Vulnerable, tb.Vulnerable)
		}
	})

	t.Run("not vulnerable when first resumption echoes 1-byte sid", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		tb := Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return serveTicketHandshake(false), nil
				}
				data := append(
					testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, []byte{0x01})),
					testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})...,
				)

				return &testutil.StubConn{Data: data}, nil
			},
		}

		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != result.NotVulnerable || dials.Load() != 2 {
			t.Fatalf("expected not vulnerable with 2 dials, got vuln=%s dials=%d", tb.Vulnerable, dials.Load())
		}
	})

	t.Run("not vulnerable when tickets disabled", func(t *testing.T) {
		t.Parallel()

		var dials atomic.Int32
		tb := Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)

				return serveTicketHandshake(true), nil
			},
		}

		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if tb.Vulnerable != result.NotVulnerable || dials.Load() != 1 {
			t.Fatalf("expected not vulnerable with 1 dial, got vuln=%s dials=%d", tb.Vulnerable, dials.Load())
		}
	})

	t.Run("not vulnerable on initial tls alert", func(t *testing.T) {
		t.Parallel()

		alert := testutil.BuildTLSRecord(t, tlsutil.RecordTypeAlert, ftls.VersionTLS12, []byte{tlsutil.AlertLevelFatal, 40})
		tb := Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{Data: alert}, nil
			},
		}

		if err := tb.Check("example.com", "443"); err != nil {
			t.Fatalf("expected nil error on tls alert, got %v", err)
		}
		if tb.Vulnerable != result.NotVulnerable {
			t.Fatalf("expected %s, got %s", result.NotVulnerable, tb.Vulnerable)
		}
	})

	t.Run("error propagation", func(t *testing.T) {
		t.Parallel()

		dialErr := errors.New("dial boom")
		tb := Ticketbleed{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, dialErr
			},
		}
		if err := tb.Check("example.com", "443"); !errors.Is(err, dialErr) {
			t.Fatalf("expected dial error, got %v", err)
		}

		stlsErr := errors.New("starttls boom")
		tb = Ticketbleed{
			StartTLS: func(context.Context, net.Conn, string) error {
				return stlsErr
			},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{}, nil
			},
		}
		if err := tb.Check("example.com", "443"); !errors.Is(err, stlsErr) {
			t.Fatalf("expected starttls error, got %v", err)
		}

		// Resumption #1 dial error
		var dials atomic.Int32
		tb = Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return serveTicketHandshake(false), nil
				}

				return nil, dialErr
			},
		}
		if err := tb.Check("example.com", "443"); !errors.Is(err, dialErr) {
			t.Fatalf("expected resumption dial error, got %v", err)
		}

		// Resumption #2 dial error
		dials.Store(0)
		tb = Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				switch dials.Add(1) {
				case 1:
					return serveTicketHandshake(false), nil
				case 2:
					sid := make([]byte, 32)
					sid[0], sid[1] = 0x01, 0xaa
					data := append(
						testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, buildServerHello(t, sid)),
						testutil.BuildTLSRecord(t, tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})...,
					)

					return &testutil.StubConn{Data: data}, nil
				default:
					return nil, dialErr
				}
			},
		}
		if err := tb.Check("example.com", "443"); !errors.Is(err, dialErr) {
			t.Fatalf("expected second resumption error, got %v", err)
		}

		// Resumption StartTLS / SetDeadline / Write errors
		params := &ticketParams{version: ftls.VersionTLS12, cipherSuite: ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, ticket: []byte("tkt")}
		tb = Ticketbleed{
			StartTLS: func(context.Context, net.Conn, string) error { return stlsErr },
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{}, nil
			},
		}
		if _, _, err := tb.probeResumption(context.Background(), "example.com", "443", params, []byte{0x01}); !errors.Is(err, stlsErr) {
			t.Fatalf("expected resumption starttls error, got %v", err)
		}

		dlErr := errors.New("deadline boom")
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		tb = Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{SetDeadlineErr: dlErr}, nil
			},
		}
		if _, _, err := tb.probeResumption(ctx, "example.com", "443", params, []byte{0x01}); !errors.Is(err, dlErr) {
			t.Fatalf("expected deadline error, got %v", err)
		}

		wrErr := errors.New("write boom")
		tb = Ticketbleed{
			StartTLS: testutil.NoopStartTLS,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return &testutil.StubConn{WriteErr: wrErr}, nil
			},
		}
		if _, _, err := tb.probeResumption(context.Background(), "example.com", "443", params, []byte{0x01}); !errors.Is(err, wrErr) {
			t.Fatalf("expected write error, got %v", err)
		}
	})
}

func TestTicketbleedHelpers(t *testing.T) {
	t.Parallel()

	var zero Ticketbleed
	if zero.dialFunc() == nil || zero.startTLSFunc() == nil {
		t.Fatal("expected default dialFunc and startTLSFunc to be non-nil")
	}

	if suites := allGoTLS10to12CipherSuites(); len(suites) == 0 {
		t.Fatal("expected non-empty TLS 1.0-1.2 cipher suites")
	}

	rec12, err := buildResumptionClientHello("example.com", &ticketParams{
		version:              ftls.VersionTLS12,
		cipherSuite:          ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		ticket:               []byte("ticket-12"),
		extendedMasterSecret: true,
	}, []byte{0x01})
	if err != nil || rec12[0] != tlsutil.RecordTypeHandshake {
		t.Fatalf("unexpected TLS 1.2 resumption ClientHello: err=%v", err)
	}

	rec10, err := buildResumptionClientHello("127.0.0.1", &ticketParams{
		version:     ftls.VersionTLS10,
		cipherSuite: ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
		ticket:      []byte("ticket-10"),
	}, []byte{0x02})
	if err != nil || rec10[0] != tlsutil.RecordTypeHandshake {
		t.Fatalf("unexpected TLS 1.0 resumption ClientHello: err=%v", err)
	}

	// Tap observes ServerHello ExtendedMasterSecret.
	sh := &ftls.ServerHelloMsg{
		Vers:                 ftls.VersionTLS12,
		Random:               make([]byte, 32),
		CipherSuite:          ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		ExtendedMasterSecret: true,
	}
	shBytes, err := sh.Marshal()
	if err != nil {
		t.Fatalf("marshal ServerHello: %v", err)
	}
	tap := &ticketTapConn{Conn: &testutil.StubConn{Data: testutil.BuildTLSRecord(t, tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shBytes)}}
	buf := make([]byte, 256)
	_, _ = tap.Read(buf)
	if !tap.extendedMasterSecret {
		t.Fatal("expected extendedMasterSecret=true on tap")
	}
}

func TestCheckConsistencyAndProfileBehavior(t *testing.T) {
	t.Parallel()

	// Empty host/port validation.
	var tb Ticketbleed
	if err := tb.CheckContext(context.Background(), "", "443"); err == nil || tb.Status() != result.Error {
		t.Fatalf("expected empty host error, got err=%v status=%s", err, tb.Status())
	}
	if err := tb.CheckContext(context.Background(), "example.com", ""); err == nil || tb.Status() != result.Error {
		t.Fatalf("expected empty port error, got err=%v status=%s", err, tb.Status())
	}

	// Pre-canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tb.CheckContext(ctx, "example.com", "443"); !errors.Is(err, context.Canceled) || tb.Status() != result.Error {
		t.Fatalf("expected context.Canceled, got err=%v status=%s", err, tb.Status())
	}
	if err := tb.CheckWithProfile(ctx, &tlsprofile.Profile{Host: "example.com", Port: "443"}); !errors.Is(err, context.Canceled) || tb.Status() != result.Error {
		t.Fatalf("expected context.Canceled from CheckWithProfile, got err=%v status=%s", err, tb.Status())
	}

	// Invalid profiles.
	if err := tb.CheckWithProfile(context.Background(), nil); err == nil || tb.Status() != result.Error {
		t.Fatalf("expected error for nil profile, got err=%v status=%s", err, tb.Status())
	}
	if err := tb.CheckWithProfile(context.Background(), &tlsprofile.Profile{Port: "443"}); err == nil || tb.Status() != result.Error {
		t.Fatalf("expected error for empty host profile, got err=%v status=%s", err, tb.Status())
	}
	if err := tb.CheckWithProfile(context.Background(), &tlsprofile.Profile{Host: "example.com"}); err == nil || tb.Status() != result.Error {
		t.Fatalf("expected error for empty port profile, got err=%v status=%s", err, tb.Status())
	}

	// TLS 1.3-only profile short-circuits without probing.
	probeCalled := false
	tbProbe := Ticketbleed{
		probe: func(context.Context, string, string) (bool, error) {
			probeCalled = true

			return true, nil
		},
	}
	if err := tbProbe.CheckWithProfile(context.Background(), &tlsprofile.Profile{
		Host:              "example.com",
		Port:              "443",
		SupportedVersions: []uint16{ftls.VersionTLS13},
	}); err != nil || tbProbe.Status() != result.NotVulnerable || probeCalled {
		t.Fatalf("expected TLS 1.3 short-circuit, got err=%v status=%s called=%v", err, tbProbe.Status(), probeCalled)
	}

	// TLS 1.2 profile runs probe and ProfileBuilder delegates without recursion.
	tbBuilder := Ticketbleed{
		Timeout: 250 * time.Millisecond,
		ProfileBuilder: func(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("expected deadline from Check")
			}

			return &tlsprofile.Profile{
				Host:              host,
				Port:              port,
				SupportedVersions: []uint16{ftls.VersionTLS12},
			}, nil
		},
		probe: func(context.Context, string, string) (bool, error) {
			probeCalled = true

			return true, nil
		},
	}
	if err := tbBuilder.Check("example.com", "443"); err != nil || !probeCalled || tbBuilder.Status() != result.Vulnerable {
		t.Fatalf("expected vulnerable via ProfileBuilder, got err=%v called=%v status=%s", err, probeCalled, tbBuilder.Status())
	}
}

func TestDHEOnlyTicketbleedFallback(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		ticket     []byte
		leakSID    bool
		wantStatus string
	}{
		{name: "vulnerable leaked session id", ticket: []byte("dhe-ticket"), leakSID: true, wantStatus: result.Vulnerable},
		{name: "safe echoed 1-byte session id", ticket: []byte("dhe-ticket"), leakSID: false, wantStatus: result.NotVulnerable},
		{name: "no ticket issued", ticket: nil, leakSID: false, wantStatus: result.NotVulnerable},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var dials atomic.Int32
			tb := Ticketbleed{
				StartTLS: testutil.NoopStartTLS,
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					n := dials.Add(1)
					cConn, sConn := net.Pipe()
					go func() {
						defer sConn.Close()
						_ = sConn.SetDeadline(time.Now().Add(3 * time.Second))
						if n <= 2 {
							_, _ = dhetest.Handshake(sConn, dhetest.ServerConfig{
								Version:       tls.VersionTLS12,
								CipherSuite:   ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
								SessionTicket: tc.ticket,
							})

							return
						}
						hr := tlsutil.NewHandshakeReader(sConn)
						chMsg, err := hr.Next()
						if err != nil {
							return
						}
						ch := &ftls.ClientHelloMsg{}
						if !ch.Unmarshal(chMsg.Raw) {
							return
						}
						sid := append([]byte(nil), ch.SessionId...)
						if tc.leakSID && len(sid) == 1 {
							leaked := make([]byte, 32)
							leaked[0] = sid[0]
							leaked[1] = 0xbe
							leaked[2] = 0xef
							sid = leaked
						}
						sh := &ftls.ServerHelloMsg{
							Vers:              ftls.VersionTLS12,
							Random:            make([]byte, 32),
							SessionId:         sid,
							CipherSuite:       ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
							CompressionMethod: ftls.CompressionNone,
						}
						shBytes, err := sh.Marshal()
						if err != nil {
							return
						}
						rec1, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, ftls.VersionTLS12, shBytes)
						rec2, _ := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, ftls.VersionTLS12, []byte{0x01})
						_, _ = sConn.Write(append(rec1, rec2...))
					}()

					return cConn, nil
				},
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			if err := tb.CheckContext(ctx, "dh2048.badssl.com", "443"); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tb.Vulnerable != tc.wantStatus {
				t.Fatalf("expected %s, got %s", tc.wantStatus, tb.Vulnerable)
			}
		})
	}
}
