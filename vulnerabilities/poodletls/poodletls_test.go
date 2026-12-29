package poodletls

import (
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/internal/poodletest"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

type testWrapper struct{ *POODLETLS }

func (w testWrapper) VulnerableField() string { return w.Vulnerable }

func TestPOODLETLSWrapper(t *testing.T) {
	t.Parallel()

	poodletest.RunWrapperSuite(t, poodleactive.KindPOODLETLS, func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) poodletest.WrapperChecker {
		return testWrapper{&POODLETLS{ProfileBuilder: pb, OracleProbe: op}}
	})

	poodletest.RunTransportSuite(t, func(dial result.DialFunc, startTLS result.StartTLSFunc, timeout time.Duration, pb poodleactive.ProfileBuilderFunc) poodletest.WrapperChecker {
		return testWrapper{&POODLETLS{DialContext: dial, StartTLS: startTLS, Timeout: timeout, ProfileBuilder: pb}}
	})
}
