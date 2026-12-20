package goldendoodle

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

// profileBuilderFunc and oracleProbeFunc are package-level for deterministic tests.
var profileBuilderFunc poodleactive.ProfileBuilderFunc
var oracleProbeFunc poodleactive.VariantProbeFunc

// GOLDENDOODLE checks for the GOLDENDOODLE CBC padding oracle.
type GOLDENDOODLE struct {
	Vulnerable string `json:"vulnerable"`
}

// Check probes for GOLDENDOODLE (invalid-MAC records leak padding validity).
func (g *GOLDENDOODLE) Check(host, port string) error {
	return g.CheckContext(context.Background(), host, port)
}

// CheckContext probes for GOLDENDOODLE using ctx for cancellation and deadlines.
func (g *GOLDENDOODLE) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindGOLDENDOODLE, profileBuilderFunc, oracleProbeFunc)
	g.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for GOLDENDOODLE if TLS 1.0-1.2 CBC is supported.
func (g *GOLDENDOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindGOLDENDOODLE, oracleProbeFunc)
	g.Vulnerable = result

	return err
}
