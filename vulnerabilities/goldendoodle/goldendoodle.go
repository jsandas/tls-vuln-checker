package goldendoodle

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*GOLDENDOODLE)(nil)

// GOLDENDOODLE checks for the GOLDENDOODLE CBC padding oracle.
type GOLDENDOODLE struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
	DialContext    result.DialFunc                 `json:"-"`
	StartTLS       result.StartTLSFunc             `json:"-"`
	Timeout        time.Duration                   `json:"-"`
}

// Status returns the result status string for the check.
func (g *GOLDENDOODLE) Status() string {
	return g.Vulnerable
}

func (g *GOLDENDOODLE) checkTimeout() time.Duration {
	if g != nil && g.Timeout > 0 {
		return g.Timeout
	}

	return defaultCheckTimeout
}

func (g *GOLDENDOODLE) profileBuilder() poodleactive.ProfileBuilderFunc {
	if g != nil && g.ProfileBuilder != nil {
		return g.ProfileBuilder
	}

	if g != nil && (g.DialContext != nil || g.StartTLS != nil || g.Timeout > 0) {
		prof := &tlsprofile.Profiler{
			DialContext: g.DialContext,
			StartTLS:    g.StartTLS,
			Timeout:     g.Timeout,
		}

		return prof.Build
	}

	return nil
}

func (g *GOLDENDOODLE) oracleProbe() poodleactive.VariantProbeFunc {
	if g != nil && g.OracleProbe != nil {
		return g.OracleProbe
	}

	if g != nil && (g.DialContext != nil || g.StartTLS != nil || g.Timeout > 0) {
		prober := &poodleactive.Prober{
			DialContext: g.DialContext,
			StartTLS:    g.StartTLS,
			Timeout:     g.Timeout,
		}

		return prober.CheckVariant
	}

	return nil
}

// Check probes for GOLDENDOODLE (invalid-MAC records leak padding validity).
func (g *GOLDENDOODLE) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), g.checkTimeout())
	defer cancel()

	return g.CheckContext(ctx, host, port)
}

// CheckContext probes for GOLDENDOODLE using ctx for cancellation and deadlines.
func (g *GOLDENDOODLE) CheckContext(ctx context.Context, host, port string) error {
	g.Vulnerable = ""

	res, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindGOLDENDOODLE, g.profileBuilder(), g.oracleProbe())
	g.Vulnerable = res

	return err
}

// CheckWithProfile evaluates profile and probes for GOLDENDOODLE if TLS 1.0-1.2 CBC is supported.
func (g *GOLDENDOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	g.Vulnerable = ""

	res, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindGOLDENDOODLE, g.oracleProbe())
	g.Vulnerable = res

	return err
}
