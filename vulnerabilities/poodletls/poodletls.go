package poodletls

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

// profileBuilderFunc and oracleProbeFunc are package-level for deterministic tests.
var profileBuilderFunc poodleactive.ProfileBuilderFunc
var oracleProbeFunc poodleactive.VariantProbeFunc

// POODLETLS checks for POODLE-TLS (CVE-2014-8730).
type POODLETLS struct {
	Vulnerable string `json:"vulnerable"`
}

// Check probes for POODLE-TLS (valid MAC with corrupted non-final padding bytes accepted).
func (p *POODLETLS) Check(host, port string) error {
	return p.CheckContext(context.Background(), host, port)
}

// CheckContext probes for POODLE-TLS using ctx for cancellation and deadlines.
func (p *POODLETLS) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindPOODLETLS, profileBuilderFunc, oracleProbeFunc)
	p.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for POODLE-TLS if TLS 1.0-1.2 CBC is supported.
func (p *POODLETLS) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindPOODLETLS, oracleProbeFunc)
	p.Vulnerable = result

	return err
}
