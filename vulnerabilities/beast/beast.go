package beast

import (
	"context"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

// BEAST checks for SSL 3.0 or TLS 1.0 + CBC suite risk conditions (CVE-2011-3389).
type BEAST struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
}

func (b *BEAST) profileBuilder() tlsprofile.BuilderFunc {
	if b != nil && b.ProfileBuilder != nil {
		return b.ProfileBuilder
	}

	return tlsprofile.Build
}

// Check reports vulnerable when SSL 3.0 or TLS 1.0 and a CBC suite are both supported.
func (b *BEAST) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return b.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for BEAST risk conditions using ctx.
func (b *BEAST) CheckContext(ctx context.Context, host, port string) error {
	profile, err := b.profileBuilder()(ctx, host, port)
	if err != nil {
		b.Vulnerable = result.Error

		return err
	}

	return b.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for BEAST risk conditions.
func (b *BEAST) CheckWithProfile(profile *tlsprofile.Profile) error {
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
