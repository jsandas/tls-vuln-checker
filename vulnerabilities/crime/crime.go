package crime

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var _ result.ProfileChecker = (*CRIME)(nil)

// CRIME checks for TLS-level compression support (CVE-2012-4929).
type CRIME struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (c *CRIME) Status() string {
	return c.Vulnerable
}

func (c *CRIME) reset() {
	c.Vulnerable = ""
}

func (c *CRIME) checkTimeout() time.Duration {
	if c != nil && c.Timeout > 0 {
		return c.Timeout
	}

	return defaultCheckTimeout
}

func (c *CRIME) profileBuilder() tlsprofile.BuilderFunc {
	if c != nil && c.ProfileBuilder != nil {
		return c.ProfileBuilder
	}

	if c != nil && (c.DialContext != nil || c.StartTLS != nil || c.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: c.DialContext,
			StartTLS:    c.StartTLS,
			Timeout:     c.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when TLS compression is negotiated during probing.
func (c *CRIME) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), c.checkTimeout())
	defer cancel()

	return c.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for TLS compression support using ctx.
func (c *CRIME) CheckContext(ctx context.Context, host, port string) error {
	c.reset()

	if host == "" || port == "" {
		c.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		c.Vulnerable = result.Error

		return err
	}

	profile, err := c.profileBuilder()(ctx, host, port)
	if err != nil {
		c.Vulnerable = result.Error

		return err
	}

	return c.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for CRIME exposure.
func (c *CRIME) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	c.reset()

	if err := ctx.Err(); err != nil {
		c.Vulnerable = result.Error

		return err
	}

	if profile == nil {
		c.Vulnerable = result.Error

		return errors.New("profile is required")
	}

	if profile.CompressionSupported {
		c.Vulnerable = result.Vulnerable

		return nil
	}

	applicable := countCompressionApplicableVersions(profile.SupportedVersions)
	if applicable > 0 && len(profile.CompressionProbedVersions) == 0 {
		c.Vulnerable = result.Error

		return errors.New("unable to determine tls compression support")
	}

	if applicable > 0 && len(profile.CompressionProbedVersions) < applicable {
		c.Vulnerable = result.Error

		return fmt.Errorf(
			"compression probe incomplete: succeeded=%d expected=%d",
			len(profile.CompressionProbedVersions),
			applicable,
		)
	}

	c.Vulnerable = result.NotVulnerable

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
