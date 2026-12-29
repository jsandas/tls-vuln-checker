package drown

import (
	"context"
	"errors"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

const (
	// SignalNone indicates no DROWN-related signal was detected.
	SignalNone = "none"
	// SignalSSLv2Supported indicates the endpoint accepts SSLv2 connections.
	SignalSSLv2Supported = "sslv2_supported"
	// SignalExportCipherRisk indicates export RSA cipher support without SSLv2 (informational).
	SignalExportCipherRisk = "export_cipher_risk"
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

var _ result.ProfileChecker = (*DROWN)(nil)

// DROWN checks for SSLv2 support (CVE-2016-0800).
// Export RSA cipher support without SSLv2 is recorded only as an informational signal.
type DROWN struct {
	Vulnerable     string                 `json:"vulnerable"`
	Signal         string                 `json:"signal,omitempty"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (d *DROWN) Status() string {
	return d.Vulnerable
}

func (d *DROWN) reset() {
	d.Vulnerable = ""
	d.Signal = ""
}

func (d *DROWN) checkTimeout() time.Duration {
	if d != nil && d.Timeout > 0 {
		return d.Timeout
	}

	return defaultCheckTimeout
}

func (d *DROWN) profileBuilder() tlsprofile.BuilderFunc {
	if d != nil && d.ProfileBuilder != nil {
		return d.ProfileBuilder
	}

	if d != nil && (d.DialContext != nil || d.StartTLS != nil || d.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: d.DialContext,
			StartTLS:    d.StartTLS,
			Timeout:     d.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when SSLv2 is supported by the endpoint.
func (d *DROWN) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), d.checkTimeout())
	defer cancel()

	return d.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable when SSLv2 is supported using ctx.
func (d *DROWN) CheckContext(ctx context.Context, host, port string) error {
	d.reset()

	if host == "" || port == "" {
		d.Vulnerable = result.Error
		d.Signal = SignalNone

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		d.Vulnerable = result.Error
		d.Signal = SignalNone

		return err
	}

	profile, err := d.profileBuilder()(ctx, host, port)
	if err != nil {
		d.Vulnerable = result.Error
		d.Signal = SignalNone

		return err
	}

	return d.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for DROWN exposure.
func (d *DROWN) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	d.reset()

	if err := ctx.Err(); err != nil {
		d.Vulnerable = result.Error
		d.Signal = SignalNone

		return err
	}

	if profile == nil {
		d.Vulnerable = result.Error
		d.Signal = SignalNone

		return errors.New("profile is required")
	}

	if profile.SupportsVersion(ftls.VersionSSL20) {
		d.Vulnerable = result.Vulnerable
		d.Signal = SignalSSLv2Supported

		return nil
	}

	d.Vulnerable = result.NotVulnerable
	d.Signal = SignalNone

	for _, suite := range drownCipherSuites {
		if profile.SupportsCipherSuite(suite) {
			d.Signal = SignalExportCipherRisk

			return nil
		}
	}

	return nil
}
