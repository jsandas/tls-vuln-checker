package robot

import (
	"context"
	"errors"
	"testing"
)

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
