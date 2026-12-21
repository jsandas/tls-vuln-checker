package poodletls

import (
	"testing"

	"github.com/jsandas/tls-vuln-checker/v2/internal/poodletest"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodleactive"
)

type testWrapper struct{ *POODLETLS }

func (w testWrapper) Result() string { return w.Vulnerable }

func TestPOODLETLSWrapper(t *testing.T) {
	t.Parallel()

	poodletest.RunWrapperSuite(t, poodleactive.KindPOODLETLS, func(pb poodleactive.ProfileBuilderFunc, op poodleactive.VariantProbeFunc) poodletest.WrapperChecker {
		return testWrapper{&POODLETLS{ProfileBuilder: pb, OracleProbe: op}}
	})
}
