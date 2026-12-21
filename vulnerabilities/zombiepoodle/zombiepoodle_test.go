package zombiepoodle

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/internal/poodletest"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
)

type testWrapper struct{ *ZombiePOODLE }

func (w testWrapper) Result() string { return w.Vulnerable }

func TestZombiePOODLEWrapper(t *testing.T) {
	t.Parallel()

	poodletest.RunWrapperSuite(t, poodleactive.KindZombiePOODLE, func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) poodletest.WrapperChecker {
		return testWrapper{&ZombiePOODLE{ProfileBuilder: pb, OracleProbe: op}}
	})
}
