package clientreneg

import (
	"context"
	"errors"
	"testing"
)

func TestCheckVulnerable(t *testing.T) {
	old := probeFunc
	probeFunc = func(context.Context, string, string) (bool, error) {
		return true, nil
	}
	t.Cleanup(func() { probeFunc = old })

	var check ClientInitiatedRenegotiation

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerable(t *testing.T) {
	old := probeFunc
	probeFunc = func(context.Context, string, string) (bool, error) {
		return false, nil
	}
	t.Cleanup(func() { probeFunc = old })

	var check ClientInitiatedRenegotiation

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesError(t *testing.T) {
	old := probeFunc
	probeFunc = func(context.Context, string, string) (bool, error) {
		return false, errors.New("probe error")
	}
	t.Cleanup(func() { probeFunc = old })

	var check ClientInitiatedRenegotiation

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected probe error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestContainsFunctions(t *testing.T) {
	serverHello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00}
	if !containsServerHello(serverHello) {
		t.Fatal("expected serverhello detection")
	}

	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
	if !containsAlert(alert) {
		t.Fatal("expected alert detection")
	}
}
