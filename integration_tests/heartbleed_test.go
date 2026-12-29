//go:build integration

package integrationtests

import (
	"context"
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/heartbleed"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

type heartbleedCase struct {
	endpoint           testEndpoint
	expectedVulnerable string
	expectedExtension  bool
	reason             string
}

func TestHeartbleed(t *testing.T) {
	cases := []heartbleedCase{
		{
			endpoint:           epPatchedTLS12TLS13,
			expectedVulnerable: result.NotVulnerable,
			expectedExtension:  false,
			reason:             "OpenSSL 3.5.7 does not advertise the heartbeat extension",
		},
		{
			endpoint:           epPatchedTLS12Only,
			expectedVulnerable: result.NotVulnerable,
			expectedExtension:  false,
			reason:             "OpenSSL 3.5.7 does not advertise the heartbeat extension regardless of TLS version range",
		},
		{
			endpoint:           epPatchedTLS10Plus,
			expectedVulnerable: result.NotVulnerable,
			expectedExtension:  false,
			reason:             "OpenSSL 3.5.7 does not advertise the heartbeat extension regardless of TLS version range",
		},
		{
			endpoint:           epVulnTLS12Only,
			expectedVulnerable: result.Vulnerable,
			expectedExtension:  true,
			reason:             "OpenSSL 1.0.1f advertises the heartbeat extension and is exploitable on TLS 1.2",
		},
		{
			endpoint:           epVulnTLS10Plus,
			expectedVulnerable: result.Vulnerable,
			expectedExtension:  true,
			reason:             "OpenSSL 1.0.1f advertises the heartbeat extension and is exploitable across TLS 1.0–1.2",
		},
		{
			endpoint:           epVulnSSLv2TLS12,
			expectedVulnerable: result.Vulnerable,
			expectedExtension:  true,
			reason:             "OpenSSL 1.0.1f advertises the heartbeat extension and is exploitable across all configured protocol versions",
		},
		{
			endpoint:           epPostfixSMTP,
			expectedVulnerable: result.NotVulnerable,
			expectedExtension:  true,
			reason:             "Postfix 2.11.0 SMTP STARTTLS runs Ubuntu-patched OpenSSL 1.0.1f-1ubuntu2.27 (advertises heartbeat extension but drops malformed Heartbleed requests)",
		},
		{
			endpoint:           epPostfixSubmission,
			expectedVulnerable: result.NotVulnerable,
			expectedExtension:  true,
			reason:             "Postfix 2.11.0 submission STARTTLS runs Ubuntu-patched OpenSSL 1.0.1f-1ubuntu2.27 (advertises heartbeat extension but drops malformed Heartbleed requests)",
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

			var check heartbleed.Heartbleed
			if err := check.CheckWithProfile(ctx, profile); err != nil {
				t.Fatalf("heartbleed check returned unexpected error: %v", err)
			}

			if check.ExtensionEnabled != tc.expectedExtension {
				t.Errorf("expected heartbeat extension enabled=%v, got=%v\n  scenario: %s",
					tc.expectedExtension, check.ExtensionEnabled, tc.reason)
			}

			assertVuln(t, tc.endpoint.name, check.Vulnerable, tc.expectedVulnerable, tc.reason)
		})
	}
}
