package beast

import (
	"context"
	"crypto/tls"
	"strings"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// BEAST checks for the TLS 1.0 + CBC suite risk condition.
type BEAST struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when TLS 1.0 and a CBC suite are both supported.
func (b *BEAST) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		b.Vulnerable = testFailed

		return err
	}

	if !profile.SupportsVersion(tls.VersionTLS10) {
		b.Vulnerable = notVulnerable

		return nil
	}

	suites := profile.CipherSuitesForVersion(tls.VersionTLS10)
	for _, suite := range suites {
		if isCBCSuite(suite) {
			b.Vulnerable = vulnerable

			return nil
		}
	}

	b.Vulnerable = notVulnerable

	return nil
}

func isCBCSuite(suite uint16) bool {
	name := ftls.CipherToName[suite]

	return strings.Contains(name, "_CBC_")
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
