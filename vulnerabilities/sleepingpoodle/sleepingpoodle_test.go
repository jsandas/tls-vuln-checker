package sleepingpoodle

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/internal/poodletest"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
)

type testWrapper struct{ *SleepingPOODLE }

func (w testWrapper) Result() string { return w.Vulnerable }

func TestSleepingPOODLEWrapper(t *testing.T) {
	t.Parallel()

	poodletest.RunWrapperSuite(t, poodleactive.KindSleepingPOODLE, func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) poodletest.WrapperChecker {
		return testWrapper{&SleepingPOODLE{ProfileBuilder: pb, OracleProbe: op}}
	})
}
