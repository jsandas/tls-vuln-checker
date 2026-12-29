package poodletls

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*POODLETLS)(nil)

// POODLETLS checks for POODLE-TLS (CVE-2014-8730).
type POODLETLS struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
	DialContext    result.DialFunc                 `json:"-"`
	StartTLS       result.StartTLSFunc             `json:"-"`
	Timeout        time.Duration                   `json:"-"`
}

// Status returns the result status string for the check.
func (p *POODLETLS) Status() string {
	return p.Vulnerable
}

func (p *POODLETLS) checkTimeout() time.Duration {
	if p != nil && p.Timeout > 0 {
		return p.Timeout
	}

	return defaultCheckTimeout
}

func (p *POODLETLS) profileBuilder() poodleactive.ProfileBuilderFunc {
	if p != nil && p.ProfileBuilder != nil {
		return p.ProfileBuilder
	}

	if p != nil && (p.DialContext != nil || p.StartTLS != nil || p.Timeout > 0) {
		prof := &tlsprofile.Profiler{
			DialContext: p.DialContext,
			StartTLS:    p.StartTLS,
			Timeout:     p.Timeout,
		}

		return prof.Build
	}

	return nil
}

func (p *POODLETLS) oracleProbe() poodleactive.VariantProbeFunc {
	if p != nil && p.OracleProbe != nil {
		return p.OracleProbe
	}

	if p != nil && (p.DialContext != nil || p.StartTLS != nil || p.Timeout > 0) {
		prober := &poodleactive.Prober{
			DialContext: p.DialContext,
			StartTLS:    p.StartTLS,
			Timeout:     p.Timeout,
		}

		return prober.CheckVariant
	}

	return nil
}

// Check probes for POODLE-TLS (valid MAC with corrupted non-final padding bytes accepted).
func (p *POODLETLS) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), p.checkTimeout())
	defer cancel()

	return p.CheckContext(ctx, host, port)
}

// CheckContext probes for POODLE-TLS using ctx for cancellation and deadlines.
func (p *POODLETLS) CheckContext(ctx context.Context, host, port string) error {
	p.Vulnerable = ""

	res, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindPOODLETLS, p.profileBuilder(), p.oracleProbe())
	p.Vulnerable = res

	return err
}

// CheckWithProfile evaluates profile and probes for POODLE-TLS if TLS 1.0-1.2 CBC is supported.
func (p *POODLETLS) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	p.Vulnerable = ""

	res, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindPOODLETLS, p.oracleProbe())
	p.Vulnerable = res

	return err
}
