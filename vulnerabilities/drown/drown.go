package drown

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

const (
	signalNone             = "none"
	signalSSLv2Supported   = "sslv2_supported"
	signalExportCipherRisk = "export_cipher_risk"
)

var drownCipherSuites = []uint16{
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

// DROWN checks for SSLv2 or SSLv2-export cipher support signals.
type DROWN struct {
	Vulnerable string `json:"vulnerable"`
	Signal     string `json:"signal"`
}

// Check reports vulnerable when SSLv2 or SSLv2-export style suites are supported.
func (d *DROWN) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		d.Vulnerable = testFailed
		d.Signal = signalNone

		return err
	}

	if profile.SupportsVersion(ftls.VersionSSL20) {
		d.Vulnerable = vulnerable
		d.Signal = signalSSLv2Supported

		return nil
	}

	for _, suite := range drownCipherSuites {
		if profile.SupportsCipherSuite(suite) {
			d.Vulnerable = vulnerable
			d.Signal = signalExportCipherRisk

			return nil
		}
	}

	d.Vulnerable = notVulnerable
	d.Signal = signalNone

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
