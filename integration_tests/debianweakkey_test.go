//go:build integration

package integrationtests

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey"
)

func configureWeakKeyBlacklist(check *debianweakkey.DebianWeakKey) {
	if envPath := os.Getenv("WEAKKEY_PATH"); envPath != "" {
		check.BlacklistDir = envPath

		return
	}

	localDir := filepath.Join("..", "resources", "weakkeys")
	if _, err := os.Stat(filepath.Join(localDir, "blacklist.RSA-2048")); err == nil {
		check.BlacklistDir = localDir

		return
	}

	// Fall back to empty valid blacklist files when integration CI has not run `make setup-local`.
	emptyBlacklist := []byte("# synthetic empty blacklist for integration test\n")
	check.BlacklistFS = fstest.MapFS{
		"blacklist.RSA-512":  &fstest.MapFile{Data: emptyBlacklist},
		"blacklist.RSA-1024": &fstest.MapFile{Data: emptyBlacklist},
		"blacklist.RSA-2048": &fstest.MapFile{Data: emptyBlacklist},
		"blacklist.RSA-4096": &fstest.MapFile{Data: emptyBlacklist},
	}
}

func TestDebianWeakKey(t *testing.T) {
	endpoints := []testEndpoint{
		epPatchedTLS12TLS13,
		epVulnTLS12Only,
		epVulnSSLv2TLS12,
		epPostfixSMTP,
		epPostfixSubmission,
	}

	for _, ep := range endpoints {
		ep := ep
		t.Run(ep.name, func(t *testing.T) {
			t.Parallel()

			profile := profileForEndpoint(t, ep)
			if profile.PublicKey() == nil {
				t.Fatalf("expected profile for %s to include leaf certificate public key", ep.name)
			}

			var check debianweakkey.DebianWeakKey
			configureWeakKeyBlacklist(&check)

			if err := check.CheckWithProfile(profile); err != nil {
				t.Fatalf("debianweakkey check failed: %v", err)
			}

			assertVuln(t, ep.name, check.Vulnerable, "no", "test fixture certificate should not be a known Debian weak key")
			if check.KeyType == "" || check.KeySize <= 0 {
				t.Errorf("expected populated KeyType and KeySize, got type=%q size=%d", check.KeyType, check.KeySize)
			}
		})
	}
}

func TestDebianWeakKeyEndToEnd(t *testing.T) {
	t.Parallel()

	host, port := waitForEndpoint(t, epPatchedTLS12TLS13)

	var check debianweakkey.DebianWeakKey
	configureWeakKeyBlacklist(&check)

	if err := check.Check(host, port); err != nil {
		t.Fatalf("debianweakkey end-to-end check failed: %v", err)
	}

	assertVuln(t, "debianweakkey_e2e_"+epPatchedTLS12TLS13.name, check.Vulnerable, "no",
		"smoke test confirming 1-RTT Check() extracts certificate and checks blacklist")
}
