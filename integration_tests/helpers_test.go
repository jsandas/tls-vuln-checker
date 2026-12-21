//go:build integration

package integrationtests

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

type testEndpoint struct {
	name        string
	envPrefix   string
	defaultHost string
	defaultPort string
}

func (e testEndpoint) addr() (string, string) {
	return envDefault(e.envPrefix+"_HOST", e.defaultHost),
		envDefault(e.envPrefix+"_PORT", e.defaultPort)
}

var (
	epPatchedTLS12TLS13 = testEndpoint{
		name:        "patched_openssl_tls12_tls13",
		envPrefix:   "TLS_PATCHED_TLS12_TLS13",
		defaultHost: "127.0.0.1",
		defaultPort: "443",
	}
	epPatchedTLS12Only = testEndpoint{
		name:        "patched_openssl_tls12_only",
		envPrefix:   "TLS_PATCHED_TLS12_ONLY",
		defaultHost: "127.0.0.1",
		defaultPort: "1443",
	}
	epPatchedTLS10Plus = testEndpoint{
		name:        "patched_openssl_tls10_plus",
		envPrefix:   "TLS_PATCHED_TLS10_PLUS",
		defaultHost: "127.0.0.1",
		defaultPort: "2443",
	}
	epVulnTLS12Only = testEndpoint{
		name:        "vulnerable_openssl_tls12_only",
		envPrefix:   "TLS_VULN_TLS12_ONLY",
		defaultHost: "127.0.0.1",
		defaultPort: "3443",
	}
	epVulnTLS10Plus = testEndpoint{
		name:        "vulnerable_openssl_tls10_plus",
		envPrefix:   "TLS_VULN_TLS10_PLUS",
		defaultHost: "127.0.0.1",
		defaultPort: "4443",
	}
	epVulnSSLv2TLS12 = testEndpoint{
		name:        "vulnerable_openssl_sslv2_tls12",
		envPrefix:   "TLS_VULN_SSLV2_TLS12",
		defaultHost: "127.0.0.1",
		defaultPort: "5443",
	}
	epPostfixSMTP = testEndpoint{
		name:        "postfix_starttls_smtp_25",
		envPrefix:   "POSTFIX_SMTP_25",
		defaultHost: "127.0.0.1",
		defaultPort: "25",
	}
	epPostfixSubmission = testEndpoint{
		name:        "postfix_starttls_submission_587",
		envPrefix:   "POSTFIX_SUBMISSION_587",
		defaultHost: "127.0.0.1",
		defaultPort: "587",
	}
)

type cachedProfile struct {
	once    sync.Once
	profile *tlsprofile.Profile
	err     error
}

var (
	profileCacheMu sync.Mutex
	profileCache   = make(map[string]*cachedProfile)
)

func envDefault(key, fallback string) string {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}

	return v
}

func waitForTCPErr(host, port string) error {
	addr := net.JoinHostPort(host, port)
	deadline := time.Now().Add(15 * time.Second)

	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err == nil {
			_ = conn.Close()

			return nil
		}

		time.Sleep(300 * time.Millisecond)
	}

	return fmt.Errorf("timed out waiting for service on %s", addr)
}

func waitForTCP(t *testing.T, host, port string) {
	t.Helper()

	if err := waitForTCPErr(host, port); err != nil {
		t.Fatal(err)
	}
}

func waitForEndpoint(t *testing.T, ep testEndpoint) (string, string) {
	t.Helper()

	host, port := ep.addr()
	waitForTCP(t, host, port)

	return host, port
}

func profileForEndpoint(t *testing.T, ep testEndpoint) *tlsprofile.Profile {
	t.Helper()

	host, port := ep.addr()
	key := net.JoinHostPort(host, port)

	profileCacheMu.Lock()
	entry, ok := profileCache[key]
	if !ok {
		entry = &cachedProfile{}
		profileCache[key] = entry
	}
	profileCacheMu.Unlock()

	entry.once.Do(func() {
		if err := waitForTCPErr(host, port); err != nil {
			entry.err = err

			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		entry.profile, entry.err = tlsprofile.Build(ctx, host, port)
	})

	if entry.err != nil {
		t.Fatalf("failed to build TLS profile for %s (%s): %v", ep.name, key, entry.err)
	}

	return entry.profile
}

func assertVuln(t *testing.T, checkName, got, want, reason string) {
	t.Helper()

	if got != want {
		t.Errorf("%s expected vulnerable=%s, got=%s\n  scenario: %s", checkName, want, got, reason)
	}
}
