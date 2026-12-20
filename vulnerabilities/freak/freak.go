package freak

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

var exportRSASuites = []uint16{
	ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5,
	ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5,
	ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_MD5,
	ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5,
	ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA,
	ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_SHA,
}

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// FREAK checks for export RSA cipher support signals.
type FREAK struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when export RSA suites are supported.
func (f *FREAK) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		f.Vulnerable = testFailed

		return err
	}

	for _, suite := range exportRSASuites {
		if profile.SupportsCipherSuite(suite) {
			f.Vulnerable = vulnerable

			return nil
		}
	}

	f.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
