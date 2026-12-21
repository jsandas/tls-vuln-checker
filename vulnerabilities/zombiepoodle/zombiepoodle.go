package zombiepoodle

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

// ZombiePOODLE checks for the Zombie POODLE CBC padding oracle.
type ZombiePOODLE struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
}

// Check probes for Zombie POODLE (valid-MAC padding error distinguishable from bad-MAC errors).
func (z *ZombiePOODLE) Check(host, port string) error {
	return z.CheckContext(context.Background(), host, port)
}

// CheckContext probes for Zombie POODLE using ctx for cancellation and deadlines.
func (z *ZombiePOODLE) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindZombiePOODLE, z.ProfileBuilder, z.OracleProbe)
	z.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for Zombie POODLE if TLS 1.0-1.2 CBC is supported.
func (z *ZombiePOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindZombiePOODLE, z.OracleProbe)
	z.Vulnerable = result

	return err
}
