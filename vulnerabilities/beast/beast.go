package beast

import (
	"context"
	"errors"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*BEAST)(nil)

// BEAST checks for SSL 3.0 or TLS 1.0 + CBC suite risk conditions (CVE-2011-3389).
type BEAST struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (b *BEAST) Status() string {
	return b.Vulnerable
}

func (b *BEAST) reset() {
	b.Vulnerable = ""
}

func (b *BEAST) checkTimeout() time.Duration {
	if b != nil && b.Timeout > 0 {
		return b.Timeout
	}

	return defaultCheckTimeout
}

func (b *BEAST) profileBuilder() tlsprofile.BuilderFunc {
	if b != nil && b.ProfileBuilder != nil {
		return b.ProfileBuilder
	}

	if b != nil && (b.DialContext != nil || b.StartTLS != nil || b.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: b.DialContext,
			StartTLS:    b.StartTLS,
			Timeout:     b.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when SSL 3.0 or TLS 1.0 and a CBC suite are both supported.
func (b *BEAST) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), b.checkTimeout())
	defer cancel()

	return b.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for BEAST risk conditions using ctx.
func (b *BEAST) CheckContext(ctx context.Context, host, port string) error {
	b.reset()

	if host == "" || port == "" {
		b.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		b.Vulnerable = result.Error

		return err
	}

	profile, err := b.profileBuilder()(ctx, host, port)
	if err != nil {
		b.Vulnerable = result.Error

		return err
	}

	return b.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for BEAST risk conditions.
func (b *BEAST) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	b.reset()

	if err := ctx.Err(); err != nil {
		b.Vulnerable = result.Error

		return err
	}

	if profile == nil {
		b.Vulnerable = result.Error

		return errors.New("profile is required")
	}

	for _, version := range []uint16{ftls.VersionSSL30, ftls.VersionTLS10} {
		if !profile.SupportsVersion(version) {
			continue
		}

		for _, suite := range profile.CipherSuitesForVersion(version) {
			if poodlecommon.IsCBCSuite(suite) {
				b.Vulnerable = result.Vulnerable

				return nil
			}
		}
	}

	b.Vulnerable = result.NotVulnerable

	return nil
}
