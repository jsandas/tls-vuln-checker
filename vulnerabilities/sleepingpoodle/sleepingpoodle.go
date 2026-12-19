package sleepingpoodle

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

// SleepingPOODLE checks for the Sleeping POODLE risk signal.
type SleepingPOODLE struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when TLS 1.0-1.2 CBC support is present.
func (s *SleepingPOODLE) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		s.Vulnerable = testFailed

		return err
	}

	if poodlecommon.HasTLSCBCSupport(profile) {
		detected, probeErr := oracleProbeFunc(host, port)
		if probeErr != nil {
			s.Vulnerable = testFailed

			return probeErr
		}

		if detected {
			s.Vulnerable = vulnerable

			return nil
		}

		s.Vulnerable = notVulnerable

		return nil
	}

	s.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
