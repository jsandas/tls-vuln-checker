package goldendoodle

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

// GOLDENDOODLE checks for the GOLDENDOODLE CBC padding oracle.
type GOLDENDOODLE struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
}

// Check probes for GOLDENDOODLE (invalid-MAC records leak padding validity).
func (g *GOLDENDOODLE) Check(host, port string) error {
	return g.CheckContext(context.Background(), host, port)
}

// CheckContext probes for GOLDENDOODLE using ctx for cancellation and deadlines.
func (g *GOLDENDOODLE) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindGOLDENDOODLE, g.ProfileBuilder, g.OracleProbe)
	g.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for GOLDENDOODLE if TLS 1.0-1.2 CBC is supported.
func (g *GOLDENDOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindGOLDENDOODLE, g.OracleProbe)
	g.Vulnerable = result

	return err
}
