package poodlessl

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"

	defaultCheckTimeout = 15 * time.Second
)

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// POODLESSL checks for SSLv3 + CBC cipher support.
type POODLESSL struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when SSLv3 and a CBC suite are both supported.
func (p *POODLESSL) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return p.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable when SSLv3 and a CBC suite are both supported using ctx.
func (p *POODLESSL) CheckContext(ctx context.Context, host, port string) error {
	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		p.Vulnerable = testFailed

		return err
	}

	return p.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for SSLv3 + CBC support.
func (p *POODLESSL) CheckWithProfile(profile *tlsprofile.Profile) error {
	if poodlecommon.HasSSLv3CBCSupport(profile) {
		p.Vulnerable = vulnerable

		return nil
	}

	p.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
