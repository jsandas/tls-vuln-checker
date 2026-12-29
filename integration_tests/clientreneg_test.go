//go:build integration

package integrationtests

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/clientreneg"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

func TestClientInitiatedRenegotiation(t *testing.T) {
	cases := []struct {
		endpoint testEndpoint
		expected string
		reason   string
	}{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "nginx 1.30.0 with OpenSSL 3.5.7 rejects client-initiated renegotiation",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 with OpenSSL 1.0.1f accepts client-initiated renegotiation over SMTP STARTTLS",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.Vulnerable,
			reason:   "Postfix 2.11.0 with OpenSSL 1.0.1f accepts client-initiated renegotiation over submission STARTTLS",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			host, port := waitForEndpoint(t, tc.endpoint)

			var check clientreneg.ClientInitiatedRenegotiation
			if err := check.Check(host, port); err != nil {
				t.Fatalf("clientreneg check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}
