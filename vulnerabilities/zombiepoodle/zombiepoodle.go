package zombiepoodle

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

// ZombiePOODLE checks for the Zombie POODLE risk signal.
type ZombiePOODLE struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when TLS 1.0-1.2 CBC support is present.
func (z *ZombiePOODLE) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		z.Vulnerable = testFailed

		return err
	}

	if poodlecommon.HasTLSCBCSupport(profile) {
		detected, probeErr := oracleProbeFunc(host, port)
		if probeErr != nil {
			z.Vulnerable = testFailed

			return probeErr
		}

		if detected {
			z.Vulnerable = vulnerable

			return nil
		}

		z.Vulnerable = notVulnerable

		return nil
	}

	z.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
