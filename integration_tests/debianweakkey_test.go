//go:build integration

package integrationtests

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	weakkeys "github.com/jsandas/debian-weakkeys"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/debianweakkey"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

const weak1024PEM = `
-----BEGIN CERTIFICATE-----
MIICDzCCAXgCCQCusmyauLBA4jANBgkqhkiG9w0BAQUFADBMMQswCQYDVQQGEwJH
QjESMBAGA1UECBMJQmVya3NoaXJlMRAwDgYDVQQHEwdOZXdidXJ5MRcwFQYDVQQK
Ew5NeSBDb21wYW55IEx0ZDAeFw0wODA1MTYxODE0MDJaFw0wOTA1MTYxODE0MDJa
MEwxCzAJBgNVBAYTAkdCMRIwEAYDVQQIEwlCZXJrc2hpcmUxEDAOBgNVBAcTB05l
d2J1cnkxFzAVBgNVBAoTDk15IENvbXBhbnkgTHRkMIGfMA0GCSqGSIb3DQEBAQUA
A4GNADCBiQKBgQDl/LnqaBR7lirE3HDMt1GuJyN9XCBz2lEZthyxX65KBFGkZUiY
PwAPjlq9PDTB0gIYNMCIEDFJAJl+xl92njZhK47L8t4+PaxMpCRrM6kz1KY5/gTs
49Z33g70m/zT13sTNmHjK7720QNWCIM2GpmtodiXecDAEI7DaW0KTFSfBQIDAQAB
MA0GCSqGSIb3DQEBBQUAA4GBANNXoSJuOlQqT5JIBJs8ba+2TA9hrxXQrXUWvySy
2NyF9l4CEwPdwYf+xKde6Ga5yEY/fejLG2WEZJBa8aas7nkKqkiNBnjmqbph2gP6
7LldvthZqKkUl6BkkTr3bZEXPXa6JLHtcpRKT5ybTWIHfh0waSVmpD6o/7KictNA
Bq3R
-----END CERTIFICATE-----`

const weak2048PEM = `
-----BEGIN CERTIFICATE-----
MIIDzTCCArWgAwIBAgIJAJs7Mrs4MdflMA0GCSqGSIb3DQEBBQUAME0xCzAJBgNV
BAYTAlVTMRAwDgYDVQQIEwdBcml6b25hMRAwDgYDVQQKEwdUZXN0bGliMQ0wCwYD
VQQLEwRUZXN0MQswCQYDVQQDEwJDQTAeFw0wODA1MTIxNzM2NTZaFw0wODA2MTEx
NzM2NTZaME0xCzAJBgNVBAYTAlVTMRAwDgYDVQQIEwdBcml6b25hMRAwDgYDVQQK
EwdUZXN0bGliMQ0wCwYDVQQLEwRUZXN0MQswCQYDVQQDEwJDQTCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBANM8XW6YsOpOq3amDWoKe5xZg8WMCqHTw3lp
WBafJwJ7rIElP6V5xILohKLhzvDKgT7INZ6WENKUc8o21jwegaAQGkgaPP9YYQ6O
pyoqFYJn1m9NooZpKKI9RuAhxUQv355K3WvFNn0/dyJhCSlRExCDbnp31gi38ZH4
JBm+EYfsoYTwZlHESOqQR4gT623JvlP8ZmnTHKtjij8wY9E8ytpbSvojHc75VIbt
XS1xjDDgzkraL/3hgWAD8J0YOiXMsodKVwOVAOS2UAurfNQ13DAdGfLCVq5Pg33S
3mMOiKZSqHwfKkRCJFA9qX3D7rvHk+blvuxjHB7SeI/LHaEOCvcCAwEAAaOBrzCB
rDAdBgNVHQ4EFgQUC//QSRcOIUe7DnKguOpX+kBmqVcwfQYDVR0jBHYwdIAUC//Q
SRcOIUe7DnKguOpX+kBmqVehUaRPME0xCzAJBgNVBAYTAlVTMRAwDgYDVQQIEwdB
cml6b25hMRAwDgYDVQQKEwdUZXN0bGliMQ0wCwYDVQQLEwRUZXN0MQswCQYDVQQD
EwJDQYIJAJs7Mrs4MdflMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEFBQADggEB
ALRkK4uZ60YHeL6LYLJyhz1p/FJXNWb2TqO7kZQl3ZfkmFJF1524N/K8KrZLwIGJ
KJXUPcGTkBm/3tmvIuAMxn/MRvlEPW1nwQG81QXltObHRF5123Tl1px30Y8B00/V
VBqeKw7sMLF0b4PmnegPz77UhsGikffPJwLt6VUO0j52RW/XvpletgqcxWMHqVLK
z0V73UyaJT3wEm6zEjJINPfPwcw46IeOXcnEekon3JbDxtvm8Q706YOziPStGcel
hh+5myPwDwMgc/mH+jDBK8vyaYGb+xViHK9Fa70jkcSX/AOmYYRKfKZbaR8ba/Ee
xosT4eW/v04AyK9nfcPNbhg=
-----END CERTIFICATE-----`

const good2048PEM = `
-----BEGIN CERTIFICATE-----
MIIDVDCCAjwCAQEwDQYJKoZIhvcNAQELBQAwbTEZMBcGA1UEAwwQU2VsZi1TaWdu
ZWQgUm9vdDELMAkGA1UEBhMCVVMxCzAJBgNVBAgMAlVUMQ0wCwYDVQQHDARMZWhp
MRkwFwYDVQQKDBBTZWxmLVNpZ25lZCBJbmMuMQwwCgYDVQQLDANTUkUwHhcNMjAw
MTEzMDU1MTE4WhcNMjAwMTIwMDU1MTE4WjBzMQswCQYDVQQGEwJVUzELMAkGA1UE
CAwCVVQxDTALBgNVBAcMBExlaGkxGTAXBgNVBAoMEFNlbGYtU2lnbmVkIEluYy4x
DDAKBgNVBAsMA1NSRTEfMB0GA1UEAwwWdmFsaWQuZGlnaWNlcnR0ZXN0LmNvbTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ/1VPx0IrEnQcPQZ6sElobO
CsO8C7oTqZFpJttujRMCWpvKAizlx+tEocZTBnUcTupC0NA2FCg7CakS+JZ9phHC
mnnC5Fq2Eeehgg4vhVtU/hi2BRUW+QUV8SnIBoid6KZckaHg1qBCxT0KPH5iGpAG
S3dRpmNAgQ9x3lrHrRj+qmQxTUQ8eeUzQZhifBm+y/NmZVZq+r4MXh8imK44d1SD
BoQTSS7+jLU3SnFKu+R/y4IUU53JakJBrD1Vst6+FMgDIXD1pj+cDVlCHlNw9ccB
XSJG3VpBXdNvlxodOO7gBVIbW8zzg2WLcNJRzSKHFR9WdFhKMJzpe3dXTf9b7MkC
AwEAATANBgkqhkiG9w0BAQsFAAOCAQEABdU8Bb8EqrRlErbeKbjQen2kN7UpFHL5
TpyxQL3tlvW4W2ougiTWy6j5FX4EMCjTPg4/tBcR97Kqe4uU01JSRoCBd6zKAmrD
VZaUBWc1ly8iskOO+vZjuFa1wxhX/ugjqWHnfREqm3QHX4nuQEwjvHgZLQmuq21/
Zx3gd64aD7xL5pXt+/DILPNUD3OYKBpQ8DGW3CxKXEQZvN/D4opk7FFMnSWPCiFo
6wAwChXZBzX+v8hoFHt83QsnpFOrVD1H/RBuNBp0VBuySRlVwPYVDcutTrqMEz3z
d7+0ksvbDUmlMMZRIppmHit25taSAGPxmprKhIs2U/39qbfsrXwp4Q==
-----END CERTIFICATE-----`

func mustParseIntegrationCert(t *testing.T, pemStr string) *x509.Certificate {
	t.Helper()

	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatal("failed to decode PEM certificate")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("failed to parse X.509 certificate: %v", err)
	}

	return cert
}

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

	// Fall back to the embedded debian-weakkeys module when local files are absent.
	check.BlacklistFS = weakkeys.FS()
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

			if err := check.CheckWithProfile(context.Background(), profile); err != nil {
				t.Fatalf("debianweakkey check failed: %v", err)
			}

			assertVuln(t, ep.name, check.Vulnerable, result.NotVulnerable, "test fixture certificate should not be a known Debian weak key")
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

	assertVuln(t, "debianweakkey_e2e_"+epPatchedTLS12TLS13.name, check.Vulnerable, result.NotVulnerable,
		"smoke test confirming 1-RTT Check() extracts certificate and checks blacklist")
}

func TestDebianWeakKeyEmbeddedFS(t *testing.T) {
	t.Parallel()

	t.Run("known_weak_and_good_certificates", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name     string
			certPEM  string
			wantVuln string
			wantSig  string
			wantType string
			wantSize int
		}{
			{
				name:     "weak_rsa_1024",
				certPEM:  weak1024PEM,
				wantVuln: result.Vulnerable,
				wantSig:  debianweakkey.SignalWeakKeyMatch,
				wantType: "RSA",
				wantSize: 1024,
			},
			{
				name:     "weak_rsa_2048",
				certPEM:  weak2048PEM,
				wantVuln: result.Vulnerable,
				wantSig:  debianweakkey.SignalWeakKeyMatch,
				wantType: "RSA",
				wantSize: 2048,
			},
			{
				name:     "good_rsa_2048",
				certPEM:  good2048PEM,
				wantVuln: result.NotVulnerable,
				wantSig:  debianweakkey.SignalNone,
				wantType: "RSA",
				wantSize: 2048,
			},
		}

		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				check := debianweakkey.DebianWeakKey{
					BlacklistFS: weakkeys.FS(),
				}
				if err := check.CheckCertificate(mustParseIntegrationCert(t, tc.certPEM)); err != nil {
					t.Fatalf("debianweakkey embedded FS check failed: %v", err)
				}

				assertVuln(t, tc.name, check.Vulnerable, tc.wantVuln,
					"embedded weakkeys.FS() must accurately match known Debian weak and good RSA keys")
				if check.Signal != tc.wantSig || check.KeyType != tc.wantType || check.KeySize != tc.wantSize {
					t.Errorf("%s unexpected result: signal=%q (want %q) keyType=%q (want %q) keySize=%d (want %d)",
						tc.name, check.Signal, tc.wantSig, check.KeyType, tc.wantType, check.KeySize, tc.wantSize)
				}
			})
		}
	})

	t.Run("live_endpoint_check", func(t *testing.T) {
		t.Parallel()

		host, port := waitForEndpoint(t, epPatchedTLS12TLS13)
		check := debianweakkey.DebianWeakKey{
			BlacklistFS: weakkeys.FS(),
		}
		if err := check.Check(host, port); err != nil {
			t.Fatalf("debianweakkey embedded FS Check() failed: %v", err)
		}
		assertVuln(t, "debianweakkey_embedded_e2e_"+epPatchedTLS12TLS13.name, check.Vulnerable, result.NotVulnerable,
			"test fixture certificate should not be a known Debian weak key")
		if check.KeyType == "" || check.KeySize <= 0 {
			t.Errorf("expected populated KeyType and KeySize, got type=%q size=%d", check.KeyType, check.KeySize)
		}

		profile := profileForEndpoint(t, epPostfixSMTP)
		smtpCheck := debianweakkey.DebianWeakKey{
			BlacklistFS: weakkeys.FS(),
		}
		if err := smtpCheck.CheckWithProfile(context.Background(), profile); err != nil {
			t.Fatalf("debianweakkey embedded FS CheckWithProfile() failed: %v", err)
		}
		assertVuln(t, "debianweakkey_embedded_profile_"+epPostfixSMTP.name, smtpCheck.Vulnerable, result.NotVulnerable,
			"test fixture certificate should not be a known Debian weak key")
		if smtpCheck.KeyType == "" || smtpCheck.KeySize <= 0 {
			t.Errorf("expected populated KeyType and KeySize, got type=%q size=%d", smtpCheck.KeyType, smtpCheck.KeySize)
		}
	})
}
