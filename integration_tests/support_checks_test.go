//go:build integration

package integrationtests

import (
	"context"
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/beast"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/crime"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/drown"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/freak"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/logjam"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodlessl"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/rc4"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

type supportCase struct {
	endpoint testEndpoint
	expected string
	reason   string
}

func TestRC4(t *testing.T) {
	cases := []supportCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 with HIGH ciphers disables RC4",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 opportunistic SMTP STARTTLS enables RC4 suites",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS with medium ciphers still permits RC4 suites",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check rc4.RC4
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("rc4 check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestBEAST(t *testing.T) {
	cases := []supportCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 disables SSL 3.0 and TLS 1.0",
		},
		{
			endpoint: epVulnTLS10Plus,
			expected: result.Vulnerable,
			reason:   "OpenSSL 1.0.1f with TLS 1.0 enabled accepts CBC cipher suites",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS accepts SSL 3.0/TLS 1.0 with CBC suites",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS accepts SSL 3.0/TLS 1.0 with CBC suites",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check beast.BEAST
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("beast check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestDROWN(t *testing.T) {
	cases := []struct {
		endpoint       testEndpoint
		expected       string
		expectedSignal string
		reason         string
	}{
		{
			endpoint:       epPatchedTLS12TLS13,
			expected:       result.NotVulnerable,
			expectedSignal: drown.SignalNone,
			reason:         "OpenSSL 3.5.7 disables SSLv2 and export RSA suites",
		},
		{
			endpoint:       epVulnSSLv2TLS12,
			expected:       result.Vulnerable,
			expectedSignal: drown.SignalSSLv2Supported,
			reason:         "OpenSSL 1.0.1f SSLv2 config enables SSLv2 directly",
		},
		{
			endpoint:       epPostfixSMTP,
			expected:       result.NotVulnerable,
			expectedSignal: drown.SignalExportCipherRisk,
			reason:         "Postfix 2.11.0 port 25 uses smtpd_tls_ciphers=export, but OpenSSL 1.0.1f in this image is built with no-ssl2",
		},
		{
			endpoint:       epPostfixSubmission,
			expected:       result.NotVulnerable,
			expectedSignal: drown.SignalNone,
			reason:         "Postfix 2.11.0 port 587 uses smtpd_tls_mandatory_ciphers=medium (no export suites) and OpenSSL is built with no-ssl2",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check drown.DROWN
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("drown check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
			if check.Signal != tc.expectedSignal {
				t.Errorf("%s expected signal=%s, got=%s\n  scenario: %s",
					tc.endpoint.name, tc.expectedSignal, check.Signal, tc.reason)
			}
		})
	}
}

func TestPOODLESSL(t *testing.T) {
	cases := []supportCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 disables SSLv3",
		},
		{
			endpoint: epVulnSSLv2TLS12,
			expected: result.Vulnerable,
			reason:   "OpenSSL 1.0.1f broad config enables SSLv3 with CBC suites",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS enables SSLv3 with CBC suites",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS enables SSLv3 with CBC suites",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check poodlessl.POODLESSL
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("poodlessl check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestCRIME(t *testing.T) {
	cases := []supportCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 disables TLS-level compression",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS does not negotiate TLS compression",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS does not negotiate TLS compression",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check crime.CRIME
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("crime check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestFREAK(t *testing.T) {
	cases := []supportCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 disables export RSA suites",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 port 25 uses opportunistic TLS with smtpd_tls_ciphers=export",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 port 587 sets smtpd_tls_security_level=encrypt, applying smtpd_tls_mandatory_ciphers=medium",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check freak.FREAK
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("freak check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestLOGJAM(t *testing.T) {
	cases := []supportCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 disables export DHE suites and weak DH groups",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS offers export DHE / weak DH parameters",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS negotiates weak DH parameters (<= 1024 bits)",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			var check logjam.LOGJAM
			if err := check.CheckWithProfile(context.Background(), profileForEndpoint(t, tc.endpoint)); err != nil {
				t.Fatalf("logjam check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestSupportCheckEndToEnd(t *testing.T) {
	t.Parallel()

	host, port := waitForEndpoint(t, epPatchedTLS12TLS13)

	var check rc4.RC4
	if err := check.Check(host, port); err != nil {
		t.Fatalf("rc4 end-to-end check failed: %v", err)
	}

	assertVuln(t, "rc4_e2e_"+epPatchedTLS12TLS13.name, check.Vulnerable, result.NotVulnerable,
		"smoke test confirming Check() builds a TLS profile end-to-end on patched OpenSSL 3.5.7")
}
