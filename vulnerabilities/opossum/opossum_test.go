package opossum

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestCheckVulnerableWhenUpgradeAccepted(t *testing.T) {
	host, port, cleanup := startTestServer(t, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: TLS/1.0\r\n\r\n")
	defer cleanup()

	var check Opossum

	err := check.Check(host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenUpgradeRejected(t *testing.T) {
	host, port, cleanup := startTestServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	defer cleanup()

	var check Opossum

	err := check.Check(host, port)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesDialError(t *testing.T) {
	old := dialContextFunc
	dialContextFunc = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial error")
	}
	t.Cleanup(func() { dialContextFunc = old })

	var check Opossum

	err := check.Check("example.com", "80")
	if err == nil {
		t.Fatal("expected dial error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestAcceptsTLSUpgrade(t *testing.T) {
	if !acceptsTLSUpgrade(101, map[string][]string{
		"Connection": {"Upgrade"},
		"Upgrade":    {"TLS/1.2"},
	}) {
		t.Fatal("expected TLS upgrade acceptance")
	}

	if acceptsTLSUpgrade(200, map[string][]string{
		"Connection": {"Upgrade"},
		"Upgrade":    {"TLS/1.2"},
	}) {
		t.Fatal("expected non-101 response to be rejected")
	}
}

func startTestServer(t *testing.T, response string) (string, string, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start listener: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(response))
	}()

	host, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("failed to parse listener address: %v", err)
	}

	cleanup := func() {
		_ = ln.Close()
		<-done
	}

	return host, port, cleanup
}
