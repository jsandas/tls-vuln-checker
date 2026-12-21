package poodlessl

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/internal/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

// POODLESSL checks for SSLv3 + CBC cipher support.
type POODLESSL struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
}

func (p *POODLESSL) profileBuilder() tlsprofile.BuilderFunc {
	if p != nil && p.ProfileBuilder != nil {
		return p.ProfileBuilder
	}

	return tlsprofile.Build
}

// Check reports vulnerable when SSLv3 and a CBC suite are both supported.
func (p *POODLESSL) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return p.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable when SSLv3 and a CBC suite are both supported using ctx.
func (p *POODLESSL) CheckContext(ctx context.Context, host, port string) error {
	profile, err := p.profileBuilder()(ctx, host, port)
	if err != nil {
		p.Vulnerable = result.Error

		return err
	}

	return p.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for SSLv3 + CBC support.
func (p *POODLESSL) CheckWithProfile(profile *tlsprofile.Profile) error {
	if poodlecommon.HasSSLv3CBCSupport(profile) {
		p.Vulnerable = result.Vulnerable

		return nil
	}

	p.Vulnerable = result.NotVulnerable

	return nil
}
