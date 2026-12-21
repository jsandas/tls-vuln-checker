package sleepingpoodle

import (
	"context"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

// SleepingPOODLE checks for the Sleeping POODLE CBC padding oracle on TLS Finished records.
type SleepingPOODLE struct {
	Vulnerable     string                          `json:"vulnerable"`
	ProfileBuilder poodleactive.ProfileBuilderFunc `json:"-"`
	OracleProbe    poodleactive.VariantProbeFunc   `json:"-"`
}

// Check probes for Sleeping POODLE (padding oracle on the TLS Finished handshake record).
func (s *SleepingPOODLE) Check(host, port string) error {
	return s.CheckContext(context.Background(), host, port)
}

// CheckContext probes for Sleeping POODLE using ctx for cancellation and deadlines.
func (s *SleepingPOODLE) CheckContext(ctx context.Context, host, port string) error {
	result, err := poodleactive.RunCheck(ctx, host, port, poodleactive.KindSleepingPOODLE, s.ProfileBuilder, s.OracleProbe)
	s.Vulnerable = result

	return err
}

// CheckWithProfile evaluates profile and probes for Sleeping POODLE if TLS 1.0-1.2 CBC is supported.
func (s *SleepingPOODLE) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	result, err := poodleactive.RunCheckWithProfile(ctx, profile, poodleactive.KindSleepingPOODLE, s.OracleProbe)
	s.Vulnerable = result

	return err
}
