package zombiepoodle

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*ZombiePOODLE)(nil)

// ZombiePOODLE checks for the Zombie POODLE CBC padding oracle.
type ZombiePOODLE struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
	DialContext    result.DialFunc                 `json:"-"`
	StartTLS       result.StartTLSFunc             `json:"-"`
	Timeout        time.Duration                   `json:"-"`
}

// Status returns the result status string for the check.
func (z *ZombiePOODLE) Status() string {
	return z.Vulnerable
}

func (z *ZombiePOODLE) checkTimeout() time.Duration {
	if z != nil && z.Timeout > 0 {
		return z.Timeout
	}

	return defaultCheckTimeout
}

func (z *ZombiePOODLE) profileBuilder() poodleactive.ProfileBuilderFunc {
	if z != nil && z.ProfileBuilder != nil {
		return z.ProfileBuilder
	}

	if z != nil && (z.DialContext != nil || z.StartTLS != nil || z.Timeout > 0) {
		prof := &tlsprofile.Profiler{
			DialContext: z.DialContext,
			StartTLS:    z.StartTLS,
			Timeout:     z.Timeout,
		}

		return prof.Build
	}

	return nil
}

func (z *ZombiePOODLE) oracleProbe() poodleactive.VariantProbeFunc {
	if z != nil && z.OracleProbe != nil {
		return z.OracleProbe
	}

	if z != nil && (z.DialContext != nil || z.StartTLS != nil || z.Timeout > 0) {
		prober := &poodleactive.Prober{
			DialContext: z.DialContext,
			StartTLS:    z.StartTLS,
			Timeout:     z.Timeout,
		}

		return prober.CheckVariant
	}

	return nil
}

// Check probes for Zombie POODLE (valid-MAC padding error distinguishable from bad-MAC errors).
func (z *ZombiePOODLE) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), z.checkTimeout())
	defer cancel()

	return z.CheckContext(ctx, host, port)
}

// CheckContext probes for Zombie POODLE using ctx for cancellation and deadlines.
func (z *ZombiePOODLE) CheckContext(ctx context.Context, host, port string) error {
	z.Vulnerable = ""

	res, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindZombiePOODLE, z.profileBuilder(), z.oracleProbe())
	z.Vulnerable = res

	return err
}

// CheckWithProfile evaluates profile and probes for Zombie POODLE if TLS 1.0-1.2 CBC is supported.
func (z *ZombiePOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	z.Vulnerable = ""

	res, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindZombiePOODLE, z.oracleProbe())
	z.Vulnerable = res

	return err
}
