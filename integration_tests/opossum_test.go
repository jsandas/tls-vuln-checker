//go:build integration

package integrationtests

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/opossum"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

func TestOpossum(t *testing.T) {
	cases := []struct {
		endpoint testEndpoint
		expected string
		reason   string
	}{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "nginx 1.30.0 on port 443 is implicit TLS only and does not perform HTTP Upgrade: TLS/*",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS rejects pipelined commands across STARTTLS",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS rejects pipelined commands across STARTTLS",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			host, port := waitForEndpoint(t, tc.endpoint)

			var check opossum.Opossum
			if err := check.Check(host, port); err != nil {
				t.Fatalf("opossum check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}
