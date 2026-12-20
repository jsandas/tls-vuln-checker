package crime

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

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

// CRIME checks for TLS-level compression support (CVE-2012-4929).
type CRIME struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when TLS compression is negotiated during probing.
func (c *CRIME) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return c.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for TLS compression support using ctx.
func (c *CRIME) CheckContext(ctx context.Context, host, port string) error {
	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		c.Vulnerable = testFailed

		return err
	}

	return c.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for CRIME exposure.
func (c *CRIME) CheckWithProfile(profile *tlsprofile.Profile) error {
	if profile.CompressionSupported {
		c.Vulnerable = vulnerable

		return nil
	}

	applicable := countCompressionApplicableVersions(profile.SupportedVersions)
	if applicable > 0 && len(profile.CompressionProbedVersions) == 0 {
		c.Vulnerable = testFailed

		return errors.New("unable to determine tls compression support")
	}

	if applicable > 0 && len(profile.CompressionProbedVersions) < applicable {
		c.Vulnerable = testFailed

		return fmt.Errorf(
			"compression probe incomplete: succeeded=%d expected=%d",
			len(profile.CompressionProbedVersions),
			applicable,
		)
	}

	c.Vulnerable = notVulnerable

	return nil
}

func countCompressionApplicableVersions(versions []uint16) int {
	count := 0

	for _, version := range versions {
		if version == ftls.VersionSSL20 {
			continue
		}

		if version > ftls.VersionTLS12 {
			continue
		}

		count++
	}

	return count
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
