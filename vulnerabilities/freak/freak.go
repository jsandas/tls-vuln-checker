package freak

import (
	"context"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var exportRSASuites = []uint16{
	ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5,
	ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5,
	ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_MD5,
	ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5,
	ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA,
	ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_SHA,
}

// FREAK checks for export RSA cipher support signals (CVE-2015-0204).
type FREAK struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
}

func (f *FREAK) profileBuilder() tlsprofile.BuilderFunc {
	if f != nil && f.ProfileBuilder != nil {
		return f.ProfileBuilder
	}

	return tlsprofile.Build
}

// Check reports vulnerable when export RSA suites are supported.
func (f *FREAK) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return f.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for export RSA suite support using ctx.
func (f *FREAK) CheckContext(ctx context.Context, host, port string) error {
	profile, err := f.profileBuilder()(ctx, host, port)
	if err != nil {
		f.Vulnerable = result.Error

		return err
	}

	return f.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for FREAK exposure.
func (f *FREAK) CheckWithProfile(profile *tlsprofile.Profile) error {
	for _, suite := range exportRSASuites {
		if profile.SupportsCipherSuite(suite) {
			f.Vulnerable = result.Vulnerable

			return nil
		}
	}

	f.Vulnerable = result.NotVulnerable

	return nil
}
