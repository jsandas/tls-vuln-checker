package poodletls

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile
var oracleProbeFunc = poodleactive.CheckPaddingOracle

// POODLETLS checks for the TLS POODLE risk signal.
type POODLETLS struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when TLS 1.0-1.2 CBC support is present.
func (p *POODLETLS) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		p.Vulnerable = testFailed

		return err
	}

	if poodlecommon.HasTLSCBCSupport(profile) {
		detected, probeErr := oracleProbeFunc(host, port)
		if probeErr != nil {
			p.Vulnerable = testFailed

			return probeErr
		}

		if detected {
			p.Vulnerable = vulnerable

			return nil
		}

		p.Vulnerable = notVulnerable

		return nil
	}

	p.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
