package logjam

import (
	"context"
	"time"

	"github.com/jsandas/tls-simulator/ftls"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

var exportDHESuites = []uint16{
	ftls.TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
}

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// LOGJAM checks for export DHE cipher support signals.
type LOGJAM struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when export DHE suites are supported.
func (l *LOGJAM) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		l.Vulnerable = testFailed

		return err
	}

	for _, suite := range exportDHESuites {
		if profile.SupportsCipherSuite(suite) {
			l.Vulnerable = vulnerable

			return nil
		}
	}

	l.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
