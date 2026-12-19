package poodlessl

import (
	"context"
	"crypto/tls"
	"strings"
	"time"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

var legacyCBCSuites = map[uint16]struct{}{
	0x0008: {}, // TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x0009: {}, // TLS_RSA_WITH_DES_CBC_SHA
	0x000A: {}, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
}

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// POODLESSL checks for SSLv3 + CBC cipher support.
type POODLESSL struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when SSLv3 and a CBC suite are both supported.
func (p *POODLESSL) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		p.Vulnerable = testFailed

		return err
	}

	if !profile.SupportsVersion(tlsprofile.VersionSSL30) {
		p.Vulnerable = notVulnerable

		return nil
	}

	suites := profile.CipherSuitesForVersion(tlsprofile.VersionSSL30)
	for _, suite := range suites {
		if isCBCSuite(suite) {
			p.Vulnerable = vulnerable

			return nil
		}
	}

	p.Vulnerable = notVulnerable

	return nil
}

func isCBCSuite(suite uint16) bool {
	name := tls.CipherSuiteName(suite)
	if strings.Contains(name, "_CBC_") {
		return true
	}

	_, ok := legacyCBCSuites[suite]

	return ok
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
