//go:build integration

package integrationtests

import (
	"context"
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/ccs"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

type ccsCase struct {
	endpoint testEndpoint
	expected string
	reason   string
}

func TestCCSInjection(t *testing.T) {
	cases := []ccsCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 is patched and rejects premature CCS with a fatal alert",
		},
		{
			endpoint: epPatchedTLS12Only,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 is patched and rejects premature CCS on TLS 1.2",
		},
		{
			endpoint: epPatchedTLS10Plus,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 is patched and rejects premature CCS across TLS 1.0–1.2",
		},
		{
			endpoint: epVulnTLS12Only,
			expected: result.Vulnerable,
			reason:   "OpenSSL 1.0.1f is vulnerable to CVE-2014-0224 on TLS 1.2 as well as TLS 1.0/1.1",
		},
		{
			endpoint: epVulnTLS10Plus,
			expected: result.Vulnerable,
			reason:   "OpenSSL 1.0.1f with TLS 1.0–1.2 enabled silently accepts the premature CCS",
		},
		{
			endpoint: epVulnSSLv2TLS12,
			expected: result.Vulnerable,
			reason:   "OpenSSL 1.0.1f with broad protocol range is exploitable",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 SMTP STARTTLS runs Ubuntu-patched OpenSSL 1.0.1f-1ubuntu2.27 (CVE-2014-0224 backported)",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "Postfix 2.11.0 submission STARTTLS runs Ubuntu-patched OpenSSL 1.0.1f-1ubuntu2.27 (CVE-2014-0224 backported)",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			profile := profileForEndpoint(t, tc.endpoint)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var check ccs.CCSInjection
			if err := check.CheckWithProfile(ctx, profile); err != nil {
				t.Fatalf("CCS check returned unexpected error: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}
