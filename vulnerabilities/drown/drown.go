package drown

import (
	"context"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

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

// DROWN checks for SSLv2 support (CVE-2016-0800).
// Export RSA cipher support without SSLv2 is recorded only as an informational signal.
type DROWN struct {
	Vulnerable     string                 `json:"vulnerable"`
	Signal         string                 `json:"signal"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
}

func (d *DROWN) profileBuilder() tlsprofile.BuilderFunc {
	if d != nil && d.ProfileBuilder != nil {
		return d.ProfileBuilder
	}

	return tlsprofile.Build
}

// Check reports vulnerable when SSLv2 is supported by the endpoint.
func (d *DROWN) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return d.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable when SSLv2 is supported using ctx.
func (d *DROWN) CheckContext(ctx context.Context, host, port string) error {
	profile, err := d.profileBuilder()(ctx, host, port)
	if err != nil {
		d.Vulnerable = result.Error
		d.Signal = signalNone

		return err
	}

	return d.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for DROWN exposure.
func (d *DROWN) CheckWithProfile(profile *tlsprofile.Profile) error {
	if profile.SupportsVersion(ftls.VersionSSL20) {
		d.Vulnerable = result.Vulnerable
		d.Signal = signalSSLv2Supported

		return nil
	}

	d.Vulnerable = result.NotVulnerable
	d.Signal = signalNone

	for _, suite := range drownCipherSuites {
		if profile.SupportsCipherSuite(suite) {
			d.Signal = signalExportCipherRisk

			return nil
		}
	}

	return nil
}
