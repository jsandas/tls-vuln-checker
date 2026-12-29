package goldendoodle

import (
	"testing"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/internal/poodletest"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
)

type testWrapper struct{ *GOLDENDOODLE }

func (w testWrapper) VulnerableField() string { return w.Vulnerable }

func TestGOLDENDOODLEWrapper(t *testing.T) {
	t.Parallel()

	poodletest.RunWrapperSuite(t, poodleactive.KindGOLDENDOODLE, func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) poodletest.WrapperChecker {
		return testWrapper{&GOLDENDOODLE{ProfileBuilder: pb, OracleProbe: op}}
	})

	poodletest.RunTransportSuite(t, func(dial result.DialFunc, startTLS result.StartTLSFunc, timeout time.Duration, pb poodleactive.ProfileBuilderFunc) poodletest.WrapperChecker {
		return testWrapper{&GOLDENDOODLE{DialContext: dial, StartTLS: startTLS, Timeout: timeout, ProfileBuilder: pb}}
	})
}
