package goldendoodle

import (
	"context"
	"time"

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

// GOLDENDOODLE checks for the GOLDENDOODLE risk signal.
type GOLDENDOODLE struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when TLS 1.0-1.2 CBC support is present.
func (g *GOLDENDOODLE) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		g.Vulnerable = testFailed

		return err
	}

	if poodlecommon.HasTLSCBCSupport(profile) {
		g.Vulnerable = vulnerable

		return nil
	}

	g.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
