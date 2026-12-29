package sleepingpoodle

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*SleepingPOODLE)(nil)

// SleepingPOODLE checks for the Sleeping POODLE CBC padding oracle on TLS Finished records.
type SleepingPOODLE struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
	DialContext    result.DialFunc                 `json:"-"`
	StartTLS       result.StartTLSFunc             `json:"-"`
	Timeout        time.Duration                   `json:"-"`
}

// Status returns the result status string for the check.
func (s *SleepingPOODLE) Status() string {
	return s.Vulnerable
}

func (s *SleepingPOODLE) checkTimeout() time.Duration {
	if s != nil && s.Timeout > 0 {
		return s.Timeout
	}

	return defaultCheckTimeout
}

func (s *SleepingPOODLE) profileBuilder() poodleactive.ProfileBuilderFunc {
	if s != nil && s.ProfileBuilder != nil {
		return s.ProfileBuilder
	}

	if s != nil && (s.DialContext != nil || s.StartTLS != nil || s.Timeout > 0) {
		prof := &tlsprofile.Profiler{
			DialContext: s.DialContext,
			StartTLS:    s.StartTLS,
			Timeout:     s.Timeout,
		}

		return prof.Build
	}

	return nil
}

func (s *SleepingPOODLE) oracleProbe() poodleactive.VariantProbeFunc {
	if s != nil && s.OracleProbe != nil {
		return s.OracleProbe
	}

	if s != nil && (s.DialContext != nil || s.StartTLS != nil || s.Timeout > 0) {
		prober := &poodleactive.Prober{
			DialContext: s.DialContext,
			StartTLS:    s.StartTLS,
			Timeout:     s.Timeout,
		}

		return prober.CheckVariant
	}

	return nil
}

// Check probes for Sleeping POODLE (padding oracle on the TLS Finished handshake record).
func (s *SleepingPOODLE) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.checkTimeout())
	defer cancel()

	return s.CheckContext(ctx, host, port)
}

// CheckContext probes for Sleeping POODLE using ctx for cancellation and deadlines.
func (s *SleepingPOODLE) CheckContext(ctx context.Context, host, port string) error {
	s.Vulnerable = ""

	res, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindSleepingPOODLE, s.profileBuilder(), s.oracleProbe())
	s.Vulnerable = res

	return err
}

// CheckWithProfile evaluates profile and probes for Sleeping POODLE if TLS 1.0-1.2 CBC is supported.
func (s *SleepingPOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	s.Vulnerable = ""

	res, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindSleepingPOODLE, s.oracleProbe())
	s.Vulnerable = res

	return err
}
