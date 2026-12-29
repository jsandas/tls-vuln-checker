package freak

import (
	"context"
	"errors"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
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

var _ result.ProfileChecker = (*FREAK)(nil)

// FREAK checks for export RSA cipher support signals (CVE-2015-0204).
type FREAK struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (f *FREAK) Status() string {
	return f.Vulnerable
}

func (f *FREAK) reset() {
	f.Vulnerable = ""
}

func (f *FREAK) checkTimeout() time.Duration {
	if f != nil && f.Timeout > 0 {
		return f.Timeout
	}

	return defaultCheckTimeout
}

func (f *FREAK) profileBuilder() tlsprofile.BuilderFunc {
	if f != nil && f.ProfileBuilder != nil {
		return f.ProfileBuilder
	}

	if f != nil && (f.DialContext != nil || f.StartTLS != nil || f.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: f.DialContext,
			StartTLS:    f.StartTLS,
			Timeout:     f.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when export RSA suites are supported.
func (f *FREAK) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), f.checkTimeout())
	defer cancel()

	return f.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for export RSA suite support using ctx.
func (f *FREAK) CheckContext(ctx context.Context, host, port string) error {
	f.reset()

	if host == "" || port == "" {
		f.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		f.Vulnerable = result.Error

		return err
	}

	profile, err := f.profileBuilder()(ctx, host, port)
	if err != nil {
		f.Vulnerable = result.Error

		return err
	}

	return f.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for FREAK exposure.
func (f *FREAK) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	f.reset()

	if err := ctx.Err(); err != nil {
		f.Vulnerable = result.Error

		return err
	}

	if profile == nil {
		f.Vulnerable = result.Error

		return errors.New("profile is required")
	}

	for _, suite := range exportRSASuites {
		if profile.SupportsCipherSuite(suite) {
			f.Vulnerable = result.Vulnerable

			return nil
		}
	}

	f.Vulnerable = result.NotVulnerable

	return nil
}
