package zombiepoodle

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

// profileBuilderFunc and oracleProbeFunc are package-level for deterministic tests.
var profileBuilderFunc poodleactive.ProfileBuilderFunc
var oracleProbeFunc poodleactive.VariantProbeFunc

// ZombiePOODLE checks for the Zombie POODLE CBC padding oracle.
type ZombiePOODLE struct {
	Vulnerable string `json:"vulnerable"`
}

// Check probes for Zombie POODLE (valid-MAC padding error distinguishable from bad-MAC errors).
func (z *ZombiePOODLE) Check(host, port string) error {
	return z.CheckContext(context.Background(), host, port)
}

// CheckContext probes for Zombie POODLE using ctx for cancellation and deadlines.
func (z *ZombiePOODLE) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindZombiePOODLE, profileBuilderFunc, oracleProbeFunc)
	z.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for Zombie POODLE if TLS 1.0-1.2 CBC is supported.
func (z *ZombiePOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindZombiePOODLE, oracleProbeFunc)
	z.Vulnerable = result

	return err
}
