package poodlecommon

import (
	"crypto/tls"
	"strings"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

var legacyCBCSuites = map[uint16]struct{}{
	0x0008: {}, // TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x0009: {}, // TLS_RSA_WITH_DES_CBC_SHA
	0x000A: {}, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
}

// HasTLSCBCSupport reports whether TLS 1.0-1.2 with CBC is supported.
func HasTLSCBCSupport(profile *tlsprofile.Profile) bool {
	if profile == nil {
		return false
	}

	versions := []uint16{
		tls.VersionTLS10,
		tls.VersionTLS11,
		tls.VersionTLS12,
	}

	for _, version := range versions {
		if !profile.SupportsVersion(version) {
			continue
		}

		for _, suite := range profile.CipherSuitesForVersion(version) {
			if IsCBCSuite(suite) {
				return true
			}
		}
	}

	return false
}

// IsCBCSuite reports whether suite is a CBC-mode TLS suite.
func IsCBCSuite(suite uint16) bool {
	name := tls.CipherSuiteName(suite)
	if strings.Contains(name, "_CBC_") {
		return true
	}

	_, ok := legacyCBCSuites[suite]

	return ok
}
