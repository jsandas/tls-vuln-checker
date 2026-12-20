package robot

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"testing"
	"time"
)

type testFixtures struct {
	rsaKey    *rsa.PrivateKey
	rsaDER    []byte
	ecdsaDER  []byte
	initError error
}

var (
	fixturesOnce sync.Once
	fixtures     testFixtures
)

func getFixtures(t *testing.T) testFixtures {
	t.Helper()

	fixturesOnce.Do(func() {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			fixtures.initError = err
			return
		}

		rsaTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "rsa.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}

		rsaDER, err := x509.CreateCertificate(rand.Reader, rsaTemplate, rsaTemplate, &rsaKey.PublicKey, rsaKey)
		if err != nil {
			fixtures.initError = err
			return
		}

		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			fixtures.initError = err
			return
		}

		ecTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "ec.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}

		ecDER, err := x509.CreateCertificate(rand.Reader, ecTemplate, ecTemplate, &ecKey.PublicKey, ecKey)
		if err != nil {
			fixtures.initError = err
			return
		}

		fixtures.rsaKey = rsaKey
		fixtures.rsaDER = rsaDER
		fixtures.ecdsaDER = ecDER
	})

	if fixtures.initError != nil {
		t.Fatalf("failed to generate test fixtures: %v", fixtures.initError)
	}

	return fixtures
}

func wrapTLSRecord(recordType uint8, body []byte) []byte {
	rec := make([]byte, 5+len(body))
	rec[0] = recordType
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(body)))
	copy(rec[5:], body)

	return rec
}

func wrapHandshakeMessage(msgType uint8, body []byte) []byte {
	msg := make([]byte, 4+len(body))
	msg[0] = msgType
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)

	return msg
}

func buildCertificateHandshakeMsg(certDER []byte) []byte {
	certLen := len(certDER)
	listLen := 3 + certLen
	body := make([]byte, 3+listLen)
	body[0] = byte(listLen >> 16)
	body[1] = byte(listLen >> 8)
	body[2] = byte(listLen)
	body[3] = byte(certLen >> 16)
	body[4] = byte(certLen >> 8)
	body[5] = byte(certLen)
	copy(body[6:], certDER)

	return wrapHandshakeMessage(handshakeTypeCertificate, body)
}

func buildServerHelloDoneHandshakeMsg() []byte {
	return wrapHandshakeMessage(handshakeTypeServerDone, nil)
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return false }

type dummyAddr string

func (d dummyAddr) Network() string { return "pipe" }
func (d dummyAddr) String() string  { return string(d) }

type stubConn struct {
	mu              sync.Mutex
	reader          io.Reader
	written         bytes.Buffer
	closed          bool
	readErr         error
	writeErr        error
	writeFailOnCall int
	writeCalls      int
	setReadDLFn     func(call int) error
	readDLCalls     int
	setWriteDLFn    func(call int) error
	writeDLCalls    int
}

func newStubConn(data []byte) *stubConn {
	return &stubConn{reader: bytes.NewReader(data)}
}

func (c *stubConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	err := c.readErr
	r := c.reader
	c.mu.Unlock()

	if err != nil {
		return 0, err
	}

	if r == nil {
		return 0, io.EOF
	}

	return r.Read(b)
}

func (c *stubConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.writeCalls++
	if c.writeErr != nil && (c.writeFailOnCall == 0 || c.writeCalls == c.writeFailOnCall) {
		return 0, c.writeErr
	}

	return c.written.Write(b)
}

func (c *stubConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()

	return nil
}

func (c *stubConn) LocalAddr() net.Addr  { return dummyAddr("local") }
func (c *stubConn) RemoteAddr() net.Addr { return dummyAddr("remote") }

func (c *stubConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}

	return c.SetWriteDeadline(t)
}

func (c *stubConn) SetReadDeadline(_ time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.readDLCalls++
	if c.setReadDLFn != nil {
		return c.setReadDLFn(c.readDLCalls)
	}

	return nil
}

func (c *stubConn) SetWriteDeadline(_ time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.writeDLCalls++
	if c.setWriteDLFn != nil {
		return c.setWriteDLFn(c.writeDLCalls)
	}

	return nil
}

func (c *stubConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.closed
}

func (c *stubConn) writtenBytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]byte(nil), c.written.Bytes()...)
}

func setupPipeServer(t *testing.T, handler func(server net.Conn)) {
	t.Helper()

	oldDial := dialContextFunc
	oldStartTLS := startTLSFunc

	var wg sync.WaitGroup

	dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		wg.Add(1)

		go func() {
			defer wg.Done()
			defer server.Close()
			handler(server)
		}()

		return client, nil
	}

	startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error {
		return nil
	}

	t.Cleanup(func() {
		wg.Wait()
		dialContextFunc = oldDial
		startTLSFunc = oldStartTLS
	})
}

func extractEncryptedPremaster(ckeRecord []byte) ([]byte, error) {
	if len(ckeRecord) < 11 {
		return nil, errors.New("client key exchange record too short")
	}

	encLen := int(binary.BigEndian.Uint16(ckeRecord[9:11]))
	if 11+encLen > len(ckeRecord) {
		return nil, errors.New("client key exchange encrypted payload truncated")
	}

	return ckeRecord[11 : 11+encLen], nil
}

func TestCheckVulnerableWhenProbeSignaturesDiffer(t *testing.T) {
	old := probeSignatureFunc
	probeSignatureFunc = func(_ context.Context, _, _ string, valid bool) (string, error) {
		if valid {
			return "timeout", nil
		}

		return "alert:2:51", nil
	}
	t.Cleanup(func() { probeSignatureFunc = old })

	var check ROBOT

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenProbeSignaturesMatch(t *testing.T) {
	old := probeSignatureFunc
	probeSignatureFunc = func(_ context.Context, _, _ string, _ bool) (string, error) {
		return "alert:2:51", nil
	}
	t.Cleanup(func() { probeSignatureFunc = old })

	var check ROBOT

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesProbeErrors(t *testing.T) {
	old := probeSignatureFunc
	probeSignatureFunc = func(_ context.Context, _, _ string, valid bool) (string, error) {
		if valid {
			return "", errors.New("probe error")
		}

		return "alert:2:51", nil
	}
	t.Cleanup(func() { probeSignatureFunc = old })

	var check ROBOT

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected probe error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckPropagatesSecondProbeError(t *testing.T) {
	old := probeSignatureFunc
	probeSignatureFunc = func(_ context.Context, _, _ string, valid bool) (string, error) {
		if valid {
			return "timeout", nil
		}

		return "", errors.New("second probe error")
	}
	t.Cleanup(func() { probeSignatureFunc = old })

	var check ROBOT

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected second probe error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestCheckEndToEnd(t *testing.T) {
	fx := getFixtures(t)
	certMsg := buildCertificateHandshakeMsg(fx.rsaDER)
	shdMsg := buildServerHelloDoneHandshakeMsg()
	serverFlight := wrapTLSRecord(recordTypeHandshake, append(certMsg, shdMsg...))

	tests := []struct {
		name         string
		differOracle bool
		wantVuln     string
	}{
		{
			name:         "VulnerableOracle",
			differOracle: true,
			wantVuln:     vulnerable,
		},
		{
			name:         "NotVulnerableUniformAlert",
			differOracle: false,
			wantVuln:     notVulnerable,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setupPipeServer(t, func(server net.Conn) {
				buf := make([]byte, 1024)
				if _, err := server.Read(buf); err != nil {
					return
				}

				if _, err := server.Write(serverFlight); err != nil {
					return
				}

				n, err := server.Read(buf)
				if err != nil {
					return
				}

				enc, err := extractEncryptedPremaster(buf[:n])
				if err != nil {
					return
				}

				_, decryptErr := rsa.DecryptPKCS1v15(rand.Reader, fx.rsaKey, enc) //nolint:staticcheck // SA1019 used to verify PKCS#1 v1.5 probe payload in tests

				if tc.differOracle && decryptErr == nil {
					_, _ = server.Write(wrapTLSRecord(recordTypeAlert, []byte{2, 51}))
				} else {
					_, _ = server.Write(wrapTLSRecord(recordTypeAlert, []byte{2, 20}))
				}
			})

			var check ROBOT

			err := check.Check("example.com", "443")
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if check.Vulnerable != tc.wantVuln {
				t.Fatalf("expected vulnerable=%s, got %s", tc.wantVuln, check.Vulnerable)
			}
		})
	}
}

func TestProbeSignature(t *testing.T) {
	fx := getFixtures(t)
	certMsg := buildCertificateHandshakeMsg(fx.rsaDER)
	shdMsg := buildServerHelloDoneHandshakeMsg()
	validServerFlight := wrapTLSRecord(recordTypeHandshake, append(certMsg, shdMsg...))

	t.Run("ValidReturnsAlertSignature", func(t *testing.T) {
		setupPipeServer(t, func(server net.Conn) {
			buf := make([]byte, 1024)
			if _, err := server.Read(buf); err != nil {
				return
			}

			if _, err := server.Write(validServerFlight); err != nil {
				return
			}

			if _, err := server.Read(buf); err != nil {
				return
			}

			_, _ = server.Write(wrapTLSRecord(recordTypeAlert, []byte{2, 51}))
		})

		sig, err := probeSignature(context.Background(), "example.com", "443", true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if sig != "alert:2:51" {
			t.Fatalf("expected alert:2:51, got %q", sig)
		}
	})

	t.Run("InvalidReturnsClosedSignature", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(validServerFlight)

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		sig, err := probeSignature(context.Background(), "example.com", "443", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if sig != "closed" {
			t.Fatalf("expected closed, got %q", sig)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})

	t.Run("ReturnsRecordSignature", func(t *testing.T) {
		setupPipeServer(t, func(server net.Conn) {
			buf := make([]byte, 1024)
			if _, err := server.Read(buf); err != nil {
				return
			}

			if _, err := server.Write(validServerFlight); err != nil {
				return
			}

			if _, err := server.Read(buf); err != nil {
				return
			}

			_, _ = server.Write(wrapTLSRecord(23, []byte("ok")))
		})

		sig, err := probeSignature(context.Background(), "example.com", "443", true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if sig != "record:23" {
			t.Fatalf("expected record:23, got %q", sig)
		}
	})

	t.Run("DialError", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("dial failed")
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, err := probeSignature(context.Background(), "example.com", "443", true)
		if err == nil {
			t.Fatal("expected dial error")
		}
	})

	t.Run("NonRSACertificateError", func(t *testing.T) {
		ecCertMsg := buildCertificateHandshakeMsg(fx.ecdsaDER)
		ecFlight := wrapTLSRecord(recordTypeHandshake, append(ecCertMsg, shdMsg...))

		setupPipeServer(t, func(server net.Conn) {
			buf := make([]byte, 1024)
			if _, err := server.Read(buf); err != nil {
				return
			}

			_, _ = server.Write(ecFlight)
		})

		_, err := probeSignature(context.Background(), "example.com", "443", true)
		if err == nil || !strings.Contains(err.Error(), "not RSA") {
			t.Fatalf("expected non-RSA error, got %v", err)
		}
	})

	t.Run("SetWriteDeadlineErrorBeforeCKE", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(validServerFlight)
		conn.setWriteDLFn = func(call int) error {
			if call == 2 {
				return errors.New("write deadline failed")
			}

			return nil
		}

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, err := probeSignature(context.Background(), "example.com", "443", true)
		if err == nil || !strings.Contains(err.Error(), "write deadline failed") {
			t.Fatalf("expected write deadline error, got %v", err)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})

	t.Run("WriteErrorSendingCKE", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(validServerFlight)
		conn.writeErr = errors.New("cke write failed")
		conn.writeFailOnCall = 2

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, err := probeSignature(context.Background(), "example.com", "443", true)
		if err == nil || !strings.Contains(err.Error(), "cke write failed") {
			t.Fatalf("expected cke write error, got %v", err)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})

	t.Run("SetReadDeadlineErrorAfterCKE", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(validServerFlight)
		conn.setReadDLFn = func(call int) error {
			if call == 2 {
				return errors.New("read deadline failed")
			}

			return nil
		}

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, err := probeSignature(context.Background(), "example.com", "443", true)
		if err == nil || !strings.Contains(err.Error(), "read deadline failed") {
			t.Fatalf("expected read deadline error, got %v", err)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})
}

func TestOpenAndReadServerHandshake(t *testing.T) {
	fx := getFixtures(t)
	certMsg := buildCertificateHandshakeMsg(fx.rsaDER)
	shdMsg := buildServerHelloDoneHandshakeMsg()
	serverFlight := wrapTLSRecord(recordTypeHandshake, append(certMsg, shdMsg...))

	t.Run("Success", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(serverFlight)

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		gotConn, gotCert, err := openAndReadServerHandshake(context.Background(), "example.com", "443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if gotConn != conn {
			t.Fatal("expected returned conn to match dialed conn")
		}

		if !bytes.Equal(gotCert, certMsg) {
			t.Fatalf("certificate message mismatch: got %d bytes, want %d bytes", len(gotCert), len(certMsg))
		}

		written := conn.writtenBytes()
		if len(written) == 0 || written[0] != recordTypeHandshake {
			t.Fatalf("expected ClientHello handshake record to be written, got %x", written)
		}
	})

	t.Run("DialError", func(t *testing.T) {
		oldDial := dialContextFunc
		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("dial boom")
		}
		t.Cleanup(func() { dialContextFunc = oldDial })

		_, _, err := openAndReadServerHandshake(context.Background(), "example.com", "443")
		if err == nil || !strings.Contains(err.Error(), "dial boom") {
			t.Fatalf("expected dial boom error, got %v", err)
		}
	})

	t.Run("StartTLSErrorClosesConn", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(nil)

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return errors.New("starttls failed") }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, _, err := openAndReadServerHandshake(context.Background(), "example.com", "443")
		if err == nil || !strings.Contains(err.Error(), "starttls failed") {
			t.Fatalf("expected starttls failed error, got %v", err)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})

	t.Run("SetWriteDeadlineErrorClosesConn", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(nil)
		conn.setWriteDLFn = func(_ int) error { return errors.New("deadline boom") }

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, _, err := openAndReadServerHandshake(context.Background(), "example.com", "443")
		if err == nil || !strings.Contains(err.Error(), "deadline boom") {
			t.Fatalf("expected deadline boom error, got %v", err)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})

	t.Run("WriteErrorClosesConn", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(nil)
		conn.writeErr = errors.New("write boom")

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, _, err := openAndReadServerHandshake(context.Background(), "example.com", "443")
		if err == nil || !strings.Contains(err.Error(), "write boom") {
			t.Fatalf("expected write boom error, got %v", err)
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})

	t.Run("WaitForHandshakeErrorClosesConn", func(t *testing.T) {
		oldDial := dialContextFunc
		oldStartTLS := startTLSFunc
		conn := newStubConn(wrapTLSRecord(recordTypeAlert, []byte{2, 40}))

		dialContextFunc = func(_ context.Context, _, _ string) (net.Conn, error) { return conn, nil }
		startTLSFunc = func(_ context.Context, _ net.Conn, _ string) error { return nil }
		t.Cleanup(func() {
			dialContextFunc = oldDial
			startTLSFunc = oldStartTLS
		})

		_, _, err := openAndReadServerHandshake(context.Background(), "example.com", "443")
		if err == nil {
			t.Fatal("expected error from waitForCertificateAndServerDone")
		}

		if !conn.isClosed() {
			t.Fatal("expected connection to be closed")
		}
	})
}

func TestWaitForCertificateAndServerDone(t *testing.T) {
	fx := getFixtures(t)
	serverHello := wrapHandshakeMessage(0x02, []byte{0x03, 0x03})
	certMsg := buildCertificateHandshakeMsg(fx.rsaDER)
	shdMsg := buildServerHelloDoneHandshakeMsg()

	t.Run("CoalescedHandshakeRecord", func(t *testing.T) {
		var payload []byte
		payload = append(payload, serverHello...)
		payload = append(payload, certMsg...)
		payload = append(payload, shdMsg...)

		conn := newStubConn(wrapTLSRecord(recordTypeHandshake, payload))

		got, err := waitForCertificateAndServerDone(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !bytes.Equal(got, certMsg) {
			t.Fatal("returned certificate message does not match")
		}
	})

	t.Run("IgnoresNonHandshakeRecord", func(t *testing.T) {
		var stream []byte
		stream = append(stream, wrapTLSRecord(0x14, []byte{0x01})...)
		stream = append(stream, wrapTLSRecord(recordTypeHandshake, certMsg)...)
		stream = append(stream, wrapTLSRecord(recordTypeHandshake, shdMsg)...)

		conn := newStubConn(stream)

		got, err := waitForCertificateAndServerDone(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !bytes.Equal(got, certMsg) {
			t.Fatal("returned certificate message does not match")
		}
	})

	t.Run("TruncatedHandshakeMessageBreaksCleanly", func(t *testing.T) {
		truncated := []byte{0x02, 0x00, 0x00, 0x10, 0x03, 0x03}

		var stream []byte
		stream = append(stream, wrapTLSRecord(recordTypeHandshake, truncated)...)
		stream = append(stream, wrapTLSRecord(recordTypeHandshake, append(certMsg, shdMsg...))...)

		conn := newStubConn(stream)

		got, err := waitForCertificateAndServerDone(conn)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !bytes.Equal(got, certMsg) {
			t.Fatal("returned certificate message does not match")
		}
	})

	t.Run("AlertBeforeServerHelloDone", func(t *testing.T) {
		conn := newStubConn(wrapTLSRecord(recordTypeAlert, []byte{2, 40}))

		_, err := waitForCertificateAndServerDone(conn)
		if err == nil || !strings.Contains(err.Error(), "received alert before server hello done") {
			t.Fatalf("expected alert error, got %v", err)
		}
	})

	t.Run("ServerHelloDoneWithoutCertificate", func(t *testing.T) {
		conn := newStubConn(wrapTLSRecord(recordTypeHandshake, shdMsg))

		_, err := waitForCertificateAndServerDone(conn)
		if err == nil || !strings.Contains(err.Error(), "certificate message not received") {
			t.Fatalf("expected missing certificate error, got %v", err)
		}
	})

	t.Run("SetReadDeadlineError", func(t *testing.T) {
		conn := newStubConn(nil)
		conn.setReadDLFn = func(_ int) error { return errors.New("dl err") }

		_, err := waitForCertificateAndServerDone(conn)
		if err == nil || !strings.Contains(err.Error(), "dl err") {
			t.Fatalf("expected deadline error, got %v", err)
		}
	})

	t.Run("ReadEOFError", func(t *testing.T) {
		conn := newStubConn(nil)

		_, err := waitForCertificateAndServerDone(conn)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	})
}

func TestExtractRSAPublicKey(t *testing.T) {
	fx := getFixtures(t)
	validRSAMsg := buildCertificateHandshakeMsg(fx.rsaDER)
	validECDSAMsg := buildCertificateHandshakeMsg(fx.ecdsaDER)

	tests := []struct {
		name    string
		msg     []byte
		wantErr string
	}{
		{
			name: "ValidRSACert",
			msg:  validRSAMsg,
		},
		{
			name:    "ShortMessage",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x02, 0x00, 0x00},
			wantErr: "invalid certificate message",
		},
		{
			name:    "WrongHandshakeType",
			msg:     []byte{0x02, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00},
			wantErr: "invalid certificate message",
		},
		{
			name:    "BodyLengthMismatch",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00},
			wantErr: "certificate message length mismatch",
		},
		{
			name:    "CertificateListMissing",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00},
			wantErr: "certificate list missing",
		},
		{
			name:    "CertificateListTooSmall",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x03, 0x00, 0x00, 0x02},
			wantErr: "certificate list invalid",
		},
		{
			name:    "CertificateListOverflowsBody",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x04, 0x00, 0x00, 0x05, 0x00},
			wantErr: "certificate list invalid",
		},
		{
			name:    "FirstCertificateZeroLength",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x06, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00},
			wantErr: "first certificate invalid",
		},
		{
			name:    "FirstCertificateOverflowsBody",
			msg:     []byte{handshakeTypeCertificate, 0x00, 0x00, 0x06, 0x00, 0x00, 0x03, 0x00, 0x00, 0x05},
			wantErr: "first certificate invalid",
		},
		{
			name:    "MalformedDER",
			msg:     buildCertificateHandshakeMsg([]byte("not-der")),
			wantErr: "x509:",
		},
		{
			name:    "NonRSACertificate",
			msg:     validECDSAMsg,
			wantErr: "server certificate key is not RSA",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pub, err := extractRSAPublicKey(tc.msg)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantErr)
				}

				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if pub.N.Cmp(fx.rsaKey.N) != 0 || pub.E != fx.rsaKey.E {
				t.Fatal("extracted RSA public key does not match fixture")
			}
		})
	}
}

func TestBuildClientKeyExchange(t *testing.T) {
	fx := getFixtures(t)
	pub := &fx.rsaKey.PublicKey

	t.Run("ValidPremaster", func(t *testing.T) {
		record, err := buildClientKeyExchange(pub, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if record[0] != recordTypeHandshake || record[1] != 0x03 || record[2] != 0x03 {
			t.Fatalf("unexpected TLS record header: %x", record[:5])
		}

		recLen := int(binary.BigEndian.Uint16(record[3:5]))
		if len(record) != 5+recLen {
			t.Fatalf("record length mismatch: got %d, want %d", len(record), 5+recLen)
		}

		if record[5] != handshakeTypeClientKeyExchg {
			t.Fatalf("expected handshake type 0x10, got 0x%x", record[5])
		}

		hsLen := int(record[6])<<16 | int(record[7])<<8 | int(record[8])
		if recLen != 4+hsLen {
			t.Fatalf("handshake length mismatch: recLen=%d, hsLen=%d", recLen, hsLen)
		}

		enc, err := extractEncryptedPremaster(record)
		if err != nil {
			t.Fatalf("failed to extract encrypted premaster: %v", err)
		}

		premaster, err := rsa.DecryptPKCS1v15(rand.Reader, fx.rsaKey, enc) //nolint:staticcheck // SA1019 used to verify PKCS#1 v1.5 probe payload in tests
		if err != nil {
			t.Fatalf("failed to decrypt premaster: %v", err)
		}

		if len(premaster) != 48 || premaster[0] != 0x03 || premaster[1] != 0x03 {
			t.Fatalf("unexpected premaster: len=%d prefix=%x", len(premaster), premaster[:2])
		}
	})

	t.Run("InvalidPremaster", func(t *testing.T) {
		record, err := buildClientKeyExchange(pub, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if record[0] != recordTypeHandshake || record[5] != handshakeTypeClientKeyExchg {
			t.Fatalf("unexpected record framing: %x", record[:9])
		}

		enc, err := extractEncryptedPremaster(record)
		if err != nil {
			t.Fatalf("failed to extract encrypted premaster: %v", err)
		}

		if len(enc) != pub.Size() {
			t.Fatalf("expected encrypted payload len %d, got %d", pub.Size(), len(enc))
		}
	})

	t.Run("TinyRSAKeyReturnsError", func(t *testing.T) {
		tinyPub := &rsa.PublicKey{N: big.NewInt(1<<16 - 1), E: 65537}

		_, err := buildClientKeyExchange(tinyPub, true)
		if err == nil {
			t.Fatal("expected error encrypting with tiny RSA key")
		}
	})
}

func TestBuildClientHello(t *testing.T) {
	record := buildClientHello("example.com")

	if len(record) < 5 {
		t.Fatalf("record too short: %d", len(record))
	}

	if record[0] != recordTypeHandshake || record[1] != 0x03 || record[2] != 0x03 {
		t.Fatalf("unexpected record header: %x", record[:5])
	}

	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	hello := record[5:]
	if len(hello) != recLen {
		t.Fatalf("hello length mismatch: got %d, want %d", len(hello), recLen)
	}

	if hello[0] != 0x01 {
		t.Fatalf("expected ClientHello type 0x01, got 0x%x", hello[0])
	}

	hsLen := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
	if hsLen != len(hello)-4 {
		t.Fatalf("handshake length mismatch: got %d, want %d", hsLen, len(hello)-4)
	}

	if hello[4] != 0x03 || hello[5] != 0x03 {
		t.Fatalf("expected TLS 1.2 version bytes, got %x", hello[4:6])
	}

	// 4 (header) + 2 (version) + 32 (random) = 38.
	if hello[38] != 0x00 {
		t.Fatalf("expected empty session ID, got len %d", hello[38])
	}

	cipherLen := binary.BigEndian.Uint16(hello[39:41])
	if cipherLen != 6 {
		t.Fatalf("expected 6 bytes of cipher suites, got %d", cipherLen)
	}

	expectedSuites := []uint16{
		tls.TLS_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	}

	for i, want := range expectedSuites {
		off := 41 + i*2
		got := binary.BigEndian.Uint16(hello[off : off+2])
		if got != want {
			t.Fatalf("cipher suite %d mismatch: got 0x%04x, want 0x%04x", i, got, want)
		}
	}

	if hello[47] != 0x01 || hello[48] != 0x00 {
		t.Fatalf("expected null compression method, got %x", hello[47:49])
	}
}

func TestReadTLSRecord(t *testing.T) {
	t.Run("ValidRecord", func(t *testing.T) {
		raw := wrapTLSRecord(recordTypeAlert, []byte{2, 51})

		recType, body, err := readTLSRecord(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if recType != recordTypeAlert || !bytes.Equal(body, []byte{2, 51}) {
			t.Fatalf("unexpected record: type=%d body=%x", recType, body)
		}
	})

	t.Run("EmptyReaderReturnsEOF", func(t *testing.T) {
		_, _, err := readTLSRecord(bytes.NewReader(nil))
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}
	})

	t.Run("ShortHeaderReturnsUnexpectedEOF", func(t *testing.T) {
		_, _, err := readTLSRecord(bytes.NewReader([]byte{0x16, 0x03}))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
		}
	})

	t.Run("TruncatedBodyReturnsUnexpectedEOF", func(t *testing.T) {
		_, _, err := readTLSRecord(bytes.NewReader([]byte{0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x02}))
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected io.ErrUnexpectedEOF, got %v", err)
		}
	})
}

func TestReadBehaviorSignature(t *testing.T) {
	tests := []struct {
		name    string
		conn    net.Conn
		wantSig string
		wantErr bool
	}{
		{
			name:    "EOFReturnsClosed",
			conn:    newStubConn(nil),
			wantSig: "closed",
		},
		{
			name:    "TimeoutErrorReturnsTimeout",
			conn:    &stubConn{readErr: timeoutErr{}},
			wantSig: "timeout",
		},
		{
			name:    "OtherErrorPropagates",
			conn:    &stubConn{readErr: errors.New("connection reset")},
			wantErr: true,
		},
		{
			name:    "TwoByteAlert",
			conn:    newStubConn(wrapTLSRecord(recordTypeAlert, []byte{2, 51})),
			wantSig: "alert:2:51",
		},
		{
			name:    "OneByteAlertFallsBackToRecord",
			conn:    newStubConn(wrapTLSRecord(recordTypeAlert, []byte{2})),
			wantSig: "record:21",
		},
		{
			name:    "NonAlertRecord",
			conn:    newStubConn(wrapTLSRecord(23, []byte("hello"))),
			wantSig: "record:23",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := readBehaviorSignature(tc.conn)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if sig != tc.wantSig {
				t.Fatalf("expected %q, got %q", tc.wantSig, sig)
			}
		})
	}
}
