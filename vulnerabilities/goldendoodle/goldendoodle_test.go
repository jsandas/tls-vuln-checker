package goldendoodle

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/internal/poodletest"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodleactive"
)

type testWrapper struct{ *GOLDENDOODLE }

func (w testWrapper) Result() string { return w.Vulnerable }

func TestGOLDENDOODLEWrapper(t *testing.T) {
	t.Parallel()

	poodletest.RunWrapperSuite(t, poodleactive.KindGOLDENDOODLE, func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) poodletest.WrapperChecker {
		return testWrapper{&GOLDENDOODLE{ProfileBuilder: pb, OracleProbe: op}}
	})
}
