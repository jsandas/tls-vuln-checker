package poodlecommon

import (
	"crypto/tls"
	"testing"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

func TestHasTLSCBCSupport(t *testing.T) {
	p := &tlsprofile.Profile{
		SupportedVersions: []uint16{tls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			tls.VersionTLS12: {tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		},
	}

	if !HasTLSCBCSupport(p) {
		t.Fatal("expected CBC TLS support to be detected")
	}

	p = &tlsprofile.Profile{
		SupportedVersions: []uint16{tls.VersionTLS13},
		SupportedCipherSuites: map[uint16][]uint16{
			tls.VersionTLS13: {0x1301},
		},
	}

	if HasTLSCBCSupport(p) {
		t.Fatal("expected no TLS 1.0-1.2 CBC support for TLS 1.3-only profile")
	}
}

func TestIsCBCSuite(t *testing.T) {
	if !IsCBCSuite(tls.TLS_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatal("expected AES CBC suite to be detected")
	}

	if !IsCBCSuite(0x000A) {
		t.Fatal("expected 3DES CBC legacy suite to be detected")
	}

	if IsCBCSuite(0x1301) {
		t.Fatal("expected TLS 1.3 AES_GCM suite to not be treated as CBC")
	}
}
