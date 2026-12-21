package poodlecommon

import (
	"crypto/tls"
	"strings"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

var legacyCBCSuites = map[uint16]struct{}{
	ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5:     {},
	ftls.TLS_RSA_WITH_IDEA_CBC_SHA:              {},
	ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA:      {},
	ftls.TLS_RSA_WITH_DES_CBC_SHA:               {},
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:          {},
	ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA:      {},
	ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5: {},
	ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA:    {},
	ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:    {},
}

// TLSCBCSuitesByVersion returns supported CBC cipher suites grouped by TLS 1.0-1.2 version.
func TLSCBCSuitesByVersion(profile *tlsprofile.Profile) map[uint16][]uint16 {
	if profile == nil {
		return nil
	}

	versions := []uint16{
		ftls.VersionTLS10,
		ftls.VersionTLS11,
		ftls.VersionTLS12,
	}

	result := make(map[uint16][]uint16)

	for _, version := range versions {
		if !profile.SupportsVersion(version) {
			continue
		}

		var cbcSuites []uint16
		for _, suite := range profile.CipherSuitesForVersion(version) {
			if IsCBCSuite(suite) {
				cbcSuites = append(cbcSuites, suite)
			}
		}

		if len(cbcSuites) > 0 {
			result[version] = cbcSuites
		}
	}

	return result
}

// HasTLSCBCSupport reports whether TLS 1.0-1.2 with CBC is supported.
func HasTLSCBCSupport(profile *tlsprofile.Profile) bool {
	return len(TLSCBCSuitesByVersion(profile)) > 0
}

// HasSSLv3CBCSupport reports whether SSLv3 with at least one CBC cipher suite is supported.
func HasSSLv3CBCSupport(profile *tlsprofile.Profile) bool {
	if profile == nil || !profile.SupportsVersion(ftls.VersionSSL30) {
		return false
	}

	for _, suite := range profile.CipherSuitesForVersion(ftls.VersionSSL30) {
		if IsCBCSuite(suite) {
			return true
		}
	}

	return false
}

// IsCBCSuite reports whether suite is a CBC-mode TLS suite.
func IsCBCSuite(suite uint16) bool {
	if strings.Contains(ftls.CipherToName[suite], "_CBC_") {
		return true
	}

	if strings.Contains(tls.CipherSuiteName(suite), "_CBC_") {
		return true
	}

	_, ok := legacyCBCSuites[suite]

	return ok
}
