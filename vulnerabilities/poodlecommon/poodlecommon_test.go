package poodlecommon

import (
	"slices"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

func TestHasTLSCBCSupport(t *testing.T) {
	if HasTLSCBCSupport(nil) {
		t.Fatal("expected nil profile to have no TLS CBC support")
	}

	p := &tlsprofile.Profile{
		SupportedVersions: []uint16{ftls.VersionTLS12},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS12: {ftls.TLS_RSA_WITH_AES_128_CBC_SHA},
		},
	}

	if !HasTLSCBCSupport(p) {
		t.Fatal("expected CBC TLS support to be detected")
	}

	p = &tlsprofile.Profile{
		SupportedVersions: []uint16{ftls.VersionTLS13},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionTLS13: {ftls.TLS_AES_128_GCM_SHA256},
		},
	}

	if HasTLSCBCSupport(p) {
		t.Fatal("expected no TLS 1.0-1.2 CBC support for TLS 1.3-only profile")
	}
}

func TestTLSCBCSuitesByVersion(t *testing.T) {
	if got := TLSCBCSuitesByVersion(nil); got != nil {
		t.Fatalf("expected nil map for nil profile, got %v", got)
	}

	p := &tlsprofile.Profile{
		SupportedVersions: []uint16{ftls.VersionSSL30, ftls.VersionTLS10, ftls.VersionTLS11, ftls.VersionTLS12, ftls.VersionTLS13},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionSSL30: {ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
			ftls.VersionTLS10: {ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, ftls.TLS_RSA_WITH_RC4_128_SHA},
			ftls.VersionTLS11: {ftls.TLS_RSA_WITH_RC4_128_SHA},
			ftls.VersionTLS12: {ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA, ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			ftls.VersionTLS13: {ftls.TLS_AES_128_GCM_SHA256},
		},
	}

	got := TLSCBCSuitesByVersion(p)
	if len(got) != 2 {
		t.Fatalf("expected 2 TLS versions with CBC suites, got %v", got)
	}

	if !slices.Equal(got[ftls.VersionTLS10], []uint16{ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}) {
		t.Fatalf("unexpected TLS 1.0 CBC suites: %v", got[ftls.VersionTLS10])
	}

	if !slices.Equal(got[ftls.VersionTLS12], []uint16{ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA}) {
		t.Fatalf("unexpected TLS 1.2 CBC suites: %v", got[ftls.VersionTLS12])
	}

	if _, ok := got[ftls.VersionTLS11]; ok {
		t.Fatalf("expected TLS 1.1 with no CBC suites to be omitted, got %v", got[ftls.VersionTLS11])
	}
}

func TestHasSSLv3CBCSupport(t *testing.T) {
	if HasSSLv3CBCSupport(nil) {
		t.Fatal("expected nil profile to have no SSLv3 CBC support")
	}

	if HasSSLv3CBCSupport(&tlsprofile.Profile{SupportedVersions: []uint16{ftls.VersionTLS10}}) {
		t.Fatal("expected no SSLv3 CBC support when SSLv3 is disabled")
	}

	if HasSSLv3CBCSupport(&tlsprofile.Profile{
		SupportedVersions: []uint16{ftls.VersionSSL30},
		SupportedCipherSuites: map[uint16][]uint16{
			ftls.VersionSSL30: {ftls.TLS_RSA_WITH_RC4_128_SHA},
		},
	}) {
		t.Fatal("expected no SSLv3 CBC support when only RC4 is enabled")
	}

	for _, suite := range []uint16{
		ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5,
		ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA,
		ftls.TLS_RSA_WITH_DES_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
		ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5,
		ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA,
		ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	} {
		p := &tlsprofile.Profile{
			SupportedVersions: []uint16{ftls.VersionSSL30},
			SupportedCipherSuites: map[uint16][]uint16{
				ftls.VersionSSL30: {suite},
			},
		}

		if !HasSSLv3CBCSupport(p) {
			t.Fatalf("expected SSLv3 CBC support for suite 0x%04x", suite)
		}
	}
}

func TestIsCBCSuite(t *testing.T) {
	cbcSuites := []uint16{
		ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5,     // 0x0006
		ftls.TLS_RSA_WITH_IDEA_CBC_SHA,              // 0x0007
		ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA,      // 0x0008
		ftls.TLS_RSA_WITH_DES_CBC_SHA,               // 0x0009
		ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,          // 0x000a
		ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,      // 0x0016
		ftls.TLS_RSA_WITH_AES_128_CBC_SHA,           // 0x002f
		ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,       // 0x0033
		ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,       // 0x0039
		ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5, // 0x0061
		ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA,    // 0x0062
		ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,    // 0xc012
	}

	for _, suite := range cbcSuites {
		if !IsCBCSuite(suite) {
			t.Fatalf("expected suite 0x%04x to be detected as CBC", suite)
		}
	}

	nonCBCSuites := []uint16{
		ftls.TLS_AES_128_GCM_SHA256,
		ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		ftls.TLS_RSA_WITH_RC4_128_SHA,
	}

	for _, suite := range nonCBCSuites {
		if IsCBCSuite(suite) {
			t.Fatalf("expected suite 0x%04x not to be treated as CBC", suite)
		}
	}
}
