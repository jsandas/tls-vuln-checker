//go:build integration

package integrationtests

import (
	"crypto/tls"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"
)

func TestTLSProfile(t *testing.T) {
	cases := []struct {
		endpoint         testEndpoint
		wantVersions     []uint16
		absentVersions   []uint16
		requireCiphers   []uint16
		expectNoCompress bool
		reason           string
	}{
		{
			endpoint:         epPatchedTLS12TLS13,
			wantVersions:     []uint16{tls.VersionTLS12, tls.VersionTLS13},
			absentVersions:   []uint16{ftls.VersionSSL20, ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS11},
			requireCiphers:   []uint16{tls.VersionTLS12},
			expectNoCompress: true,
			reason:           "OpenSSL 3.5.7 default config supports TLS 1.2 and TLS 1.3 without compression",
		},
		{
			endpoint:       epVulnTLS10Plus,
			wantVersions:   []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12},
			absentVersions: []uint16{ftls.VersionSSL20, ftls.VersionSSL30, tls.VersionTLS13},
			requireCiphers: []uint16{tls.VersionTLS10, tls.VersionTLS12},
			reason:         "OpenSSL 1.0.1f TLS 1.0+ config supports TLS 1.0 through TLS 1.2",
		},
		{
			endpoint:       epVulnSSLv2TLS12,
			wantVersions:   []uint16{ftls.VersionSSL20, ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS12},
			absentVersions: []uint16{tls.VersionTLS13},
			requireCiphers: []uint16{ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS12},
			reason:         "OpenSSL 1.0.1f broad config supports SSLv2 through TLS 1.2",
		},
		{
			endpoint:         epPostfixSMTP,
			wantVersions:     []uint16{ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS12},
			absentVersions:   []uint16{ftls.VersionSSL20, tls.VersionTLS13},
			requireCiphers:   []uint16{ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS12},
			expectNoCompress: true,
			reason:           "Postfix 2.11.0 SMTP STARTTLS (OpenSSL 1.0.1f built with no-ssl2) supports SSLv3 through TLS 1.2",
		},
		{
			endpoint:         epPostfixSubmission,
			wantVersions:     []uint16{ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS12},
			absentVersions:   []uint16{ftls.VersionSSL20, tls.VersionTLS13},
			requireCiphers:   []uint16{ftls.VersionSSL30, tls.VersionTLS10, tls.VersionTLS12},
			expectNoCompress: true,
			reason:           "Postfix 2.11.0 submission STARTTLS (OpenSSL 1.0.1f built with no-ssl2) supports SSLv3 through TLS 1.2",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.endpoint.name, func(t *testing.T) {
			t.Parallel()
			t.Logf("scenario: %s", tc.reason)

			profile := profileForEndpoint(t, tc.endpoint)

			for _, v := range tc.wantVersions {
				if !profile.SupportsVersion(v) {
					t.Errorf("expected version 0x%04x to be supported, got %v\n  scenario: %s",
						v, profile.SupportedVersions, tc.reason)
				}
			}

			for _, v := range tc.absentVersions {
				if profile.SupportsVersion(v) {
					t.Errorf("expected version 0x%04x to be unsupported, got %v\n  scenario: %s",
						v, profile.SupportedVersions, tc.reason)
				}
			}

			for _, v := range tc.requireCiphers {
				if len(profile.CipherSuitesForVersion(v)) == 0 {
					t.Errorf("expected at least one cipher suite for version 0x%04x\n  scenario: %s",
						v, tc.reason)
				}
			}

			if tc.expectNoCompress && profile.CompressionSupported {
				t.Errorf("expected CompressionSupported=false, got true (versions=%v)\n  scenario: %s",
					profile.CompressionSupportedVersions, tc.reason)
			}
		})
	}
}
