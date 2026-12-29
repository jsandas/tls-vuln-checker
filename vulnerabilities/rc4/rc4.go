package rc4

import (
	"context"
	"errors"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const defaultCheckTimeout = 15 * time.Second

var rc4Suites = []uint16{
	ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5,
	ftls.TLS_RSA_WITH_RC4_128_MD5,
	ftls.TLS_RSA_WITH_RC4_128_SHA,
	ftls.TLS_DH_anon_EXPORT_WITH_RC4_40_MD5,
	ftls.TLS_DH_anon_WITH_RC4_128_MD5,
	ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_MD5,
	ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
	ftls.TLS_DHE_DSS_WITH_RC4_128_SHA,
	ftls.TLS_PSK_WITH_RC4_128_SHA,
	ftls.TLS_RSA_PSK_WITH_RC4_128_SHA,
	ftls.TLS_ECDH_ECDSA_WITH_RC4_128_SHA,
	ftls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
	ftls.TLS_ECDH_RSA_WITH_RC4_128_SHA,
	ftls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
	ftls.TLS_ECDH_anon_WITH_RC4_128_SHA,
}

var sslv2RC4Suites = []uint32{
	ftls.SSL2_RC4_128_WITH_MD5,
	ftls.SSL2_RC4_128_EXPORT40_WITH_MD5,
	ftls.SSL2_RC4_64_WITH_MD5,
}

var _ result.ProfileChecker = (*RC4)(nil)

// RC4 checks for RC4 cipher suite support (CVE-2013-2566).
type RC4 struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (r *RC4) Status() string {
	return r.Vulnerable
}

func (r *RC4) reset() {
	r.Vulnerable = ""
}

func (r *RC4) checkTimeout() time.Duration {
	if r != nil && r.Timeout > 0 {
		return r.Timeout
	}

	return defaultCheckTimeout
}

func (r *RC4) profileBuilder() tlsprofile.BuilderFunc {
	if r != nil && r.ProfileBuilder != nil {
		return r.ProfileBuilder
	}

	if r != nil && (r.DialContext != nil || r.StartTLS != nil || r.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: r.DialContext,
			StartTLS:    r.StartTLS,
			Timeout:     r.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when the server supports any RC4 TLS or SSLv2 suite.
func (r *RC4) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), r.checkTimeout())
	defer cancel()

	return r.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for RC4 cipher support using ctx.
func (r *RC4) CheckContext(ctx context.Context, host, port string) error {
	r.reset()

	if host == "" || port == "" {
		r.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		r.Vulnerable = result.Error

		return err
	}

	profile, err := r.profileBuilder()(ctx, host, port)
	if err != nil {
		r.Vulnerable = result.Error

		return err
	}

	return r.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for RC4 cipher support.
func (r *RC4) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	r.reset()

	if err := ctx.Err(); err != nil {
		r.Vulnerable = result.Error

		return err
	}

	if profile == nil {
		r.Vulnerable = result.Error

		return errors.New("profile is required")
	}

	for _, suite := range rc4Suites {
		if profile.SupportsCipherSuite(suite) {
			r.Vulnerable = result.Vulnerable

			return nil
		}
	}

	for _, suite := range sslv2RC4Suites {
		if profile.SupportsSSLv2CipherSuite(suite) {
			r.Vulnerable = result.Vulnerable

			return nil
		}
	}

	r.Vulnerable = result.NotVulnerable

	return nil
}
