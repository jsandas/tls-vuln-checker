//go:build integration

package integrationtests

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/ticketbleed"
)

func TestTicketbleed(t *testing.T) {
	cases := []struct {
		endpoint testEndpoint
		expected string
		reason   string
	}{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 is not affected by CVE-2016-9244",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS with OpenSSL 1.0.1f is not affected by CVE-2016-9244",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS with OpenSSL 1.0.1f is not affected by CVE-2016-9244",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			host, port := waitForEndpoint(t, tc.endpoint)

			var check ticketbleed.Ticketbleed
			if err := check.Check(host, port); err != nil {
				t.Fatalf("ticketbleed check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}
