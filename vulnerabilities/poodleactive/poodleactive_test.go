package poodleactive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
)

var (
	testCertOnce sync.Once
	testCert     tls.Certificate
	testCertErr  error
)

func newSelfSignedRSACert(t *testing.T) tls.Certificate {
	t.Helper()

	testCertOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			testCertErr = err
			return
		}

		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "poodleactive.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}

		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			testCertErr = err
			return
		}

		testCert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}
	})

	if testCertErr != nil {
		t.Fatalf("failed to generate test certificate: %v", testCertErr)
	}

	return testCert
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return false }

type nonTimeoutNetErr struct{}

func (nonTimeoutNetErr) Error() string   { return "non-timeout network error" }
func (nonTimeoutNetErr) Timeout() bool   { return false }
func (nonTimeoutNetErr) Temporary() bool { return false }

type dummyAddr string

func (d dummyAddr) Network() string { return "pipe" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	reader           io.Reader
	readErr          error
	writeErr         error
	setReadDeadline  func(time.Time) error
	setWriteDeadline func(time.Time) error
}

func (c *stubConn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}

	if c.reader == nil {
		return 0, io.EOF
	}

	return c.reader.Read(p)
}

func (c *stubConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}

	return len(p), nil
}

func (c *stubConn) Close() error         { return nil }
func (c *stubConn) LocalAddr() net.Addr  { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr { return dummyAddr("remote") }
func (c *stubConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}

	return c.SetWriteDeadline(t)
}

func (c *stubConn) SetReadDeadline(t time.Time) error {
	if c.setReadDeadline != nil {
		return c.setReadDeadline(t)
	}

	return nil
}

func (c *stubConn) SetWriteDeadline(t time.Time) error {
	if c.setWriteDeadline != nil {
		return c.setWriteDeadline(t)
	}

	return nil
}

type wrappingConn struct {
	net.Conn
	writeCalls      int
	failWriteOnCall int
	writeErr        error
	writeDLCalls    int
	failWriteDLOn   int
	writeDLErr      error
	readDLCalls     int
	failReadDLOn    int
	readDLErr       error
}

func (c *wrappingConn) Write(p []byte) (int, error) {
	c.writeCalls++
	if c.failWriteOnCall > 0 && c.writeCalls == c.failWriteOnCall {
		return 0, c.writeErr
	}

	return c.Conn.Write(p)
}

func (c *wrappingConn) SetWriteDeadline(t time.Time) error {
	c.writeDLCalls++
	if c.failWriteDLOn > 0 && c.writeDLCalls == c.failWriteDLOn {
		return c.writeDLErr
	}

	return c.Conn.SetWriteDeadline(t)
}

func (c *wrappingConn) SetReadDeadline(t time.Time) error {
	c.readDLCalls++
	if c.failReadDLOn > 0 && c.readDLCalls == c.failReadDLOn {
		return c.readDLErr
	}

	return c.Conn.SetReadDeadline(t)
}

func stubNoopStartTLS(t *testing.T) {
	t.Helper()

	old := startTLSFunc
	startTLSFunc = func(context.Context, net.Conn, string) error {
		return nil
	}
	t.Cleanup(func() { startTLSFunc = old })
}

func newTestTLSServerConfig(t *testing.T) *tls.Config {
	t.Helper()

	return &tls.Config{
		Certificates: []tls.Certificate{newSelfSignedRSACert(t)},
		MinVersion:   ftls.VersionTLS12,
		MaxVersion:   ftls.VersionTLS12,
		CipherSuites: []uint16{ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
}

func TestExtractLastApplicationDataRecord(t *testing.T) {
	first := tlsRecord(0x17, []byte{0x01, 0x02})
	second := tlsRecord(0x17, []byte{0x03, 0x04, 0x05})
	alert := tlsRecord(0x15, []byte{0x02, 0x14})

	data := append(first, alert...)
	data = append(data, second...)

	got, err := extractLastApplicationDataRecord(data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(got) != len(second) {
		t.Fatalf("expected last app record length %d, got %d", len(second), len(got))
	}
}

func TestExtractLastApplicationDataRecordErrors(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{
			name: "empty input",
			data: nil,
		},
		{
			name: "only alert record",
			data: tlsRecord(0x15, []byte{0x02, 0x14}),
		},
		{
			name: "truncated record",
			data: []byte{0x17, 0x03, 0x03, 0x00, 0x10, 0x01, 0x02},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := extractLastApplicationDataRecord(tc.data); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestMutateRecord(t *testing.T) {
	record := tlsRecord(0x17, []byte{0x10, 0x11, 0x12, 0x13})

	macMutated, err := mutateRecord(record, mutateMACArea)
	if err != nil {
		t.Fatalf("unexpected error mutating MAC area: %v", err)
	}

	if macMutated[5] == record[5] {
		t.Fatal("expected first payload byte to be mutated")
	}

	paddingMutated, err := mutateRecord(record, mutatePaddingArea)
	if err != nil {
		t.Fatalf("unexpected error mutating padding area: %v", err)
	}

	if paddingMutated[len(paddingMutated)-1] == record[len(record)-1] {
		t.Fatal("expected last payload byte to be mutated")
	}
}

func TestMutateRecordErrors(t *testing.T) {
	tests := []struct {
		name     string
		record   []byte
		mutation mutationKind
	}{
		{
			name:     "too short",
			record:   []byte{0x17, 0x03, 0x03, 0x00, 0x00},
			mutation: mutateMACArea,
		},
		{
			name:     "invalid length header",
			record:   []byte{0x17, 0x03, 0x03, 0x00, 0x10, 0x01, 0x02},
			mutation: mutateMACArea,
		},
		{
			name:     "payload too small",
			record:   []byte{0x17, 0x03, 0x03, 0x00, 0x01, 0x01},
			mutation: mutateMACArea,
		},
		{
			name:     "unknown mutation",
			record:   tlsRecord(0x17, []byte{0x10, 0x11, 0x12}),
			mutation: mutationKind(99),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := mutateRecord(tc.record, tc.mutation); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestBehaviorSignature(t *testing.T) {
	if behaviorSignature(Behavior{TimedOut: true}) != "timeout" {
		t.Fatal("expected timeout signature")
	}

	if behaviorSignature(Behavior{ConnectionClosed: true}) != "closed" {
		t.Fatal("expected closed signature")
	}

	got := behaviorSignature(Behavior{RecordType: 21, AlertLevel: 2, AlertDescription: 20})
	if got != "21:2:20" {
		t.Fatalf("unexpected signature: %s", got)
	}
}

func TestReadServerBehavior(t *testing.T) {
	t.Run("header timeout", func(t *testing.T) {
		conn := &stubConn{readErr: timeoutErr{}}
		got, err := readServerBehavior(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got.TimedOut {
			t.Fatal("expected TimedOut=true")
		}
	})

	t.Run("header eof", func(t *testing.T) {
		conn := &stubConn{readErr: io.EOF}
		got, err := readServerBehavior(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got.ConnectionClosed {
			t.Fatal("expected ConnectionClosed=true")
		}
	})

	t.Run("header error", func(t *testing.T) {
		conn := &stubConn{readErr: errors.New("read failed")}
		if _, err := readServerBehavior(conn); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("body eof", func(t *testing.T) {
		truncated := []byte{0x15, 0x03, 0x03, 0x00, 0x04}
		conn := &stubConn{reader: bytes.NewReader(truncated)}
		got, err := readServerBehavior(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !got.ConnectionClosed {
			t.Fatal("expected ConnectionClosed=true")
		}
	})

	t.Run("body error", func(t *testing.T) {
		header := []byte{0x15, 0x03, 0x03, 0x00, 0x02}
		conn := &stubConn{reader: io.MultiReader(bytes.NewReader(header), errReader{err: errors.New("body err")})}
		if _, err := readServerBehavior(conn); err == nil {
			t.Fatal("expected body read error")
		}
	})

	t.Run("valid alert record", func(t *testing.T) {
		alert := tlsRecord(0x15, []byte{0x02, 0x14})
		conn := &stubConn{reader: bytes.NewReader(alert)}
		got, err := readServerBehavior(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got.RecordType != 0x15 || got.AlertLevel != 2 || got.AlertDescription != 20 {
			t.Fatalf("unexpected behavior: %+v", got)
		}
	})

	t.Run("valid non-alert record", func(t *testing.T) {
		app := tlsRecord(0x17, []byte{0xaa, 0xbb})
		conn := &stubConn{reader: bytes.NewReader(app)}
		got, err := readServerBehavior(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got.RecordType != 0x17 || got.AlertLevel != 0 || got.AlertDescription != 0 {
			t.Fatalf("unexpected behavior: %+v", got)
		}
	})
}

type errReader struct {
	err error
}

func (r errReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestIsTimeoutError(t *testing.T) {
	if !isTimeoutError(timeoutErr{}) {
		t.Fatal("expected timeout error to return true")
	}

	if isTimeoutError(nonTimeoutNetErr{}) {
		t.Fatal("expected non-timeout net error to return false")
	}

	if isTimeoutError(errors.New("plain error")) {
		t.Fatal("expected plain error to return false")
	}
}

func TestServerNameFromHost(t *testing.T) {
	if got := serverNameFromHost("127.0.0.1"); got != "" {
		t.Fatalf("expected empty server name for IPv4, got %q", got)
	}

	if got := serverNameFromHost("::1"); got != "" {
		t.Fatalf("expected empty server name for IPv6, got %q", got)
	}

	if got := serverNameFromHost("example.com"); got != "example.com" {
		t.Fatalf("expected example.com, got %q", got)
	}
}

func TestRecordingConnWrite(t *testing.T) {
	inner := &stubConn{}
	rec := &recordingConn{Conn: inner}

	n, err := rec.Write([]byte("hello"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if n != 5 || string(rec.written) != "hello" {
		t.Fatalf("unexpected write result: n=%d written=%q", n, rec.written)
	}

	failRec := &recordingConn{Conn: &stubConn{writeErr: errors.New("boom")}}
	_, err = failRec.Write([]byte("world"))
	if err == nil || !strings.Contains(err.Error(), "write failed:") {
		t.Fatalf("expected wrapped write error, got %v", err)
	}
}

func TestCheckPaddingOracleNotVulnerable(t *testing.T) {
	stubNoopStartTLS(t)

	tlsCfg := newTestTLSServerConfig(t)
	var wg sync.WaitGroup

	oldDial := dialContextFunc
	dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
		clientConn, serverConn := net.Pipe()
		wg.Add(1)

		go func() {
			defer wg.Done()
			defer serverConn.Close()

			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
			srv := tls.Server(serverConn, tlsCfg)

			if err := srv.Handshake(); err != nil {
				return
			}

			buf := make([]byte, 1024)
			if _, err := srv.Read(buf); err != nil {
				return
			}

			// Read the mutated raw TLS record directly and reply with the same
			// unencrypted alert for both probes so behavior signatures match.
			header := make([]byte, 5)
			if _, err := io.ReadFull(serverConn, header); err != nil {
				return
			}

			bodyLen := int(binary.BigEndian.Uint16(header[3:5]))
			body := make([]byte, bodyLen)
			if _, err := io.ReadFull(serverConn, body); err != nil {
				return
			}

			_, _ = serverConn.Write(tlsRecord(0x15, []byte{0x02, 0x14}))
		}()

		return clientConn, nil
	}
	t.Cleanup(func() {
		dialContextFunc = oldDial
		wg.Wait()
	})

	vulnerable, err := CheckPaddingOracle("127.0.0.1", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if vulnerable {
		t.Fatal("expected not vulnerable when both probes receive identical alert")
	}
}

func TestCheckPaddingOracleVulnerable(t *testing.T) {
	stubNoopStartTLS(t)

	tlsCfg := newTestTLSServerConfig(t)
	var wg sync.WaitGroup
	var calls atomic.Int32

	oldDial := dialContextFunc
	dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
		call := calls.Add(1)
		clientConn, serverConn := net.Pipe()
		wg.Add(1)

		go func() {
			defer wg.Done()
			defer serverConn.Close()

			_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
			srv := tls.Server(serverConn, tlsCfg)

			if err := srv.Handshake(); err != nil {
				return
			}

			buf := make([]byte, 1024)
			if _, err := srv.Read(buf); err != nil {
				return
			}

			// Read the mutated raw TLS record directly so we can return distinct alerts.
			header := make([]byte, 5)
			if _, err := io.ReadFull(serverConn, header); err != nil {
				return
			}

			bodyLen := int(binary.BigEndian.Uint16(header[3:5]))
			body := make([]byte, bodyLen)
			if _, err := io.ReadFull(serverConn, body); err != nil {
				return
			}

			if call == 1 {
				_, _ = serverConn.Write(tlsRecord(0x15, []byte{0x02, 0x14}))
			} else {
				_, _ = serverConn.Write(tlsRecord(0x15, []byte{0x02, 0x16}))
			}
		}()

		return clientConn, nil
	}
	t.Cleanup(func() {
		dialContextFunc = oldDial
		wg.Wait()
	})

	vulnerable, err := CheckPaddingOracle("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !vulnerable {
		t.Fatal("expected vulnerable when probes receive different alerts")
	}
}

func TestCheckPaddingOracleErrors(t *testing.T) {
	stubNoopStartTLS(t)

	t.Run("first probe dial error", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		vulnerable, err := CheckPaddingOracle("example.com", "443")
		if err == nil {
			t.Fatal("expected dial error")
		}

		if vulnerable {
			t.Fatal("expected vulnerable=false on error")
		}
	})

	t.Run("second probe dial error", func(t *testing.T) {
		tlsCfg := newTestTLSServerConfig(t)
		var wg sync.WaitGroup
		var calls atomic.Int32

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			if calls.Add(1) == 2 {
				return nil, errors.New("second dial failed")
			}

			clientConn, serverConn := net.Pipe()
			wg.Add(1)

			go func() {
				defer wg.Done()
				defer serverConn.Close()

				_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
				srv := tls.Server(serverConn, tlsCfg)

				if err := srv.Handshake(); err != nil {
					return
				}

				buf := make([]byte, 1024)
				if _, err := srv.Read(buf); err != nil {
					return
				}

				header := make([]byte, 5)
				if _, err := io.ReadFull(serverConn, header); err != nil {
					return
				}

				bodyLen := int(binary.BigEndian.Uint16(header[3:5]))
				body := make([]byte, bodyLen)
				if _, err := io.ReadFull(serverConn, body); err != nil {
					return
				}

				_, _ = serverConn.Write(tlsRecord(0x15, []byte{0x02, 0x14}))
			}()

			return clientConn, nil
		}
		t.Cleanup(func() {
			dialContextFunc = oldDial
			wg.Wait()
		})

		vulnerable, err := CheckPaddingOracle("example.com", "443")
		if err == nil {
			t.Fatal("expected second probe dial error")
		}

		if vulnerable {
			t.Fatal("expected vulnerable=false on error")
		}
	})
}

func TestRunMalformedRecordProbeErrorPaths(t *testing.T) {
	t.Run("starttls error", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		oldStartTLS := startTLSFunc
		startTLSFunc = func(context.Context, net.Conn, string) error {
			return errors.New("starttls failed")
		}
		t.Cleanup(func() { startTLSFunc = oldStartTLS })

		if _, err := runMalformedRecordProbe("example.com", "443", mutateMACArea); err == nil {
			t.Fatal("expected starttls error")
		}
	})

	t.Run("handshake error", func(t *testing.T) {
		stubNoopStartTLS(t)

		oldDial := dialContextFunc
		dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
			return &stubConn{readErr: io.EOF}, nil
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		if _, err := runMalformedRecordProbe("example.com", "443", mutateMACArea); err == nil {
			t.Fatal("expected handshake error")
		}
	})

	cases := []struct {
		name      string
		configure func(*wrappingConn)
		mutation  mutationKind
	}{
		{
			name: "app data write deadline error",
			configure: func(w *wrappingConn) {
				w.failWriteDLOn = 1
				w.writeDLErr = errors.New("write deadline 1")
			},
			mutation: mutateMACArea,
		},
		{
			name: "raw write deadline error",
			configure: func(w *wrappingConn) {
				w.failWriteDLOn = 2
				w.writeDLErr = errors.New("write deadline 2")
			},
			mutation: mutateMACArea,
		},
		{
			name: "raw write error",
			configure: func(w *wrappingConn) {
				w.failWriteOnCall = 4
				w.writeErr = errors.New("raw write failed")
			},
			mutation: mutateMACArea,
		},
		{
			name: "read deadline error",
			configure: func(w *wrappingConn) {
				w.failReadDLOn = 1
				w.readDLErr = errors.New("read deadline")
			},
			mutation: mutateMACArea,
		},
		{
			name:      "unknown mutation error",
			configure: func(*wrappingConn) {},
			mutation:  mutationKind(99),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubNoopStartTLS(t)

			tlsCfg := newTestTLSServerConfig(t)
			var wg sync.WaitGroup

			oldDial := dialContextFunc
			dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
				clientConn, serverConn := net.Pipe()
				w := &wrappingConn{Conn: clientConn}
				tc.configure(w)

				wg.Add(1)
				go func() {
					defer wg.Done()
					defer serverConn.Close()

					_ = serverConn.SetDeadline(time.Now().Add(3 * time.Second))
					srv := tls.Server(serverConn, tlsCfg)

					if err := srv.Handshake(); err != nil {
						return
					}

					buf := make([]byte, 1024)
					_, _ = srv.Read(buf)
					_, _ = srv.Read(buf)
				}()

				return w, nil
			}
			t.Cleanup(func() {
				dialContextFunc = oldDial
				wg.Wait()
			})

			if _, err := runMalformedRecordProbe("example.com", "443", tc.mutation); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func tlsRecord(recordType byte, payload []byte) []byte {
	record := make([]byte, 5+len(payload))
	record[0] = recordType
	record[1] = 0x03
	record[2] = 0x03
	binary.BigEndian.PutUint16(record[3:5], uint16(len(payload)))
	copy(record[5:], payload)

	return record
}
