package poodlecommon

import (
	"strings"

	"github.com/jsandas/tls-simulator/ftls"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

var legacyCBCSuites = map[uint16]struct{}{
	ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA: {},
	ftls.TLS_RSA_WITH_DES_CBC_SHA:          {},
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:     {},
}

// HasTLSCBCSupport reports whether TLS 1.0-1.2 with CBC is supported.
func HasTLSCBCSupport(profile *tlsprofile.Profile) bool {
	if profile == nil {
		return false
	}

	versions := []uint16{
		ftls.VersionTLS10,
		ftls.VersionTLS11,
		ftls.VersionTLS12,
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
	name := ftls.CipherToName[suite]
	if strings.Contains(name, "_CBC_") {
		return true
	}

	_, ok := legacyCBCSuites[suite]

	return ok
}
