//go:build integration

package integrationtests

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/robot"
)

func TestROBOT(t *testing.T) {
	cases := []struct {
		endpoint testEndpoint
		expected string
		reason   string
	}{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 mitigates Bleichenbacher RSA PKCS#1 v1.5 oracles",
		},
		{
			endpoint: epVulnTLS12Only,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 1.0.1f legacy RSA TLS 1.2 endpoint returns uniform rejection across probe vectors",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS with OpenSSL 1.0.1f shows no Bleichenbacher oracle difference",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS with OpenSSL 1.0.1f shows no Bleichenbacher oracle difference",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			host, port := waitForEndpoint(t, tc.endpoint)

			var check robot.ROBOT
			if err := check.Check(host, port); err != nil {
				t.Fatalf("robot check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}
