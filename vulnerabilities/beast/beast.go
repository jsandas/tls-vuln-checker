package beast

import (
	"context"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"

	defaultCheckTimeout = 15 * time.Second
)

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// BEAST checks for SSL 3.0 or TLS 1.0 + CBC suite risk conditions (CVE-2011-3389).
type BEAST struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when SSL 3.0 or TLS 1.0 and a CBC suite are both supported.
func (b *BEAST) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return b.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for BEAST risk conditions using ctx.
func (b *BEAST) CheckContext(ctx context.Context, host, port string) error {
	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		b.Vulnerable = testFailed

		return err
	}

	return b.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for BEAST risk conditions.
func (b *BEAST) CheckWithProfile(profile *tlsprofile.Profile) error {
	for _, version := range []uint16{ftls.VersionSSL30, ftls.VersionTLS10} {
		if !profile.SupportsVersion(version) {
			continue
		}

		for _, suite := range profile.CipherSuitesForVersion(version) {
			if poodlecommon.IsCBCSuite(suite) {
				b.Vulnerable = vulnerable

				return nil
			}
		}
	}

	b.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
