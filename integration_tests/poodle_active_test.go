//go:build integration

package integrationtests

import (
	"context"
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/goldendoodle"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodletls"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/sleepingpoodle"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/zombiepoodle"
)

type poodleActiveCase struct {
	endpoint testEndpoint
	expected string
	reason   string
}

func poodleActiveCases() []poodleActiveCase {
	return []poodleActiveCase{
		{
			endpoint: epPatchedTLS12TLS13,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 3.5.7 uses constant-time CBC handling and rejects malformed padding cleanly",
		},
		{
			endpoint: epPostfixSMTP,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 1.0.1f in Postfix 2.11.0 SMTP STARTTLS does not expose this CBC padding oracle",
		},
		{
			endpoint: epPostfixSubmission,
			expected: result.NotVulnerable,
			reason:   "OpenSSL 1.0.1f in Postfix 2.11.0 submission STARTTLS does not expose this CBC padding oracle",
		},
	}
}

func TestPOODLETLS(t *testing.T) {
	for _, tc := range poodleActiveCases() {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			profile := profileForEndpoint(t, tc.endpoint)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var check poodletls.POODLETLS
			if err := check.CheckWithProfile(ctx, profile); err != nil {
				t.Fatalf("poodletls check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestZombiePOODLE(t *testing.T) {
	for _, tc := range poodleActiveCases() {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			profile := profileForEndpoint(t, tc.endpoint)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var check zombiepoodle.ZombiePOODLE
			if err := check.CheckWithProfile(ctx, profile); err != nil {
				t.Fatalf("zombiepoodle check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestGOLDENDOODLE(t *testing.T) {
	for _, tc := range poodleActiveCases() {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			profile := profileForEndpoint(t, tc.endpoint)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var check goldendoodle.GOLDENDOODLE
			if err := check.CheckWithProfile(ctx, profile); err != nil {
				t.Fatalf("goldendoodle check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}

func TestSleepingPOODLE(t *testing.T) {
	for _, tc := range poodleActiveCases() {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			profile := profileForEndpoint(t, tc.endpoint)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var check sleepingpoodle.SleepingPOODLE
			if err := check.CheckWithProfile(ctx, profile); err != nil {
				t.Fatalf("sleepingpoodle check failed: %v", err)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expected, tc.reason)
		})
	}
}
