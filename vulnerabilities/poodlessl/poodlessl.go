package poodlessl

import (
	"context"
	"errors"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*POODLESSL)(nil)

// POODLESSL checks for SSLv3 + CBC cipher support.
type POODLESSL struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (p *POODLESSL) Status() string {
	return p.Vulnerable
}

func (p *POODLESSL) reset() {
	p.Vulnerable = ""
}

func (p *POODLESSL) checkTimeout() time.Duration {
	if p != nil && p.Timeout > 0 {
		return p.Timeout
	}

	return defaultCheckTimeout
}

func (p *POODLESSL) profileBuilder() tlsprofile.BuilderFunc {
	if p != nil && p.ProfileBuilder != nil {
		return p.ProfileBuilder
	}

	if p != nil && (p.DialContext != nil || p.StartTLS != nil || p.Timeout > 0) {
		prof := &tlsprofile.Profiler{
			DialContext: p.DialContext,
			StartTLS:    p.StartTLS,
			Timeout:     p.Timeout,
		}

		return prof.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when SSLv3 and a CBC suite are both supported.
func (p *POODLESSL) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), p.checkTimeout())
	defer cancel()

	return p.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable when SSLv3 and a CBC suite are both supported using ctx.
func (p *POODLESSL) CheckContext(ctx context.Context, host, port string) error {
	p.reset()

	if host == "" || port == "" {
		p.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		p.Vulnerable = result.Error

		return err
	}

	profile, err := p.profileBuilder()(ctx, host, port)
	if err != nil {
		p.Vulnerable = result.Error

		return err
	}

	return p.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for SSLv3 + CBC support.
func (p *POODLESSL) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	p.reset()

	if err := ctx.Err(); err != nil {
		p.Vulnerable = result.Error

		return err
	}

	if profile == nil {
		p.Vulnerable = result.Error

		return errors.New("profile is required")
	}

	if poodlecommon.HasSSLv3CBCSupport(profile) {
		p.Vulnerable = result.Vulnerable

		return nil
	}

	p.Vulnerable = result.NotVulnerable

	return nil
}
