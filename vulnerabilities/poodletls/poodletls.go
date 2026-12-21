package poodletls

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

// POODLETLS checks for POODLE-TLS (CVE-2014-8730).
type POODLETLS struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
}

// Check probes for POODLE-TLS (valid MAC with corrupted non-final padding bytes accepted).
func (p *POODLETLS) Check(host, port string) error {
	return p.CheckContext(context.Background(), host, port)
}

// CheckContext probes for POODLE-TLS using ctx for cancellation and deadlines.
func (p *POODLETLS) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindPOODLETLS, p.ProfileBuilder, p.OracleProbe)
	p.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for POODLE-TLS if TLS 1.0-1.2 CBC is supported.
func (p *POODLETLS) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindPOODLETLS, p.OracleProbe)
	p.Vulnerable = result

	return err
}
