package rc4

import (
	"context"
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

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// RC4 checks for RC4 cipher suite support (CVE-2013-2566).
type RC4 struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when the server supports any RC4 TLS or SSLv2 suite.
func (r *RC4) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return r.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for RC4 cipher support using ctx.
func (r *RC4) CheckContext(ctx context.Context, host, port string) error {
	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		r.Vulnerable = testFailed

		return err
	}

	return r.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for RC4 cipher support.
func (r *RC4) CheckWithProfile(profile *tlsprofile.Profile) error {
	for _, suite := range rc4Suites {
		if profile.SupportsCipherSuite(suite) {
			r.Vulnerable = vulnerable

			return nil
		}
	}

	for _, suite := range sslv2RC4Suites {
		if profile.SupportsSSLv2CipherSuite(suite) {
			r.Vulnerable = vulnerable

			return nil
		}
	}

	r.Vulnerable = notVulnerable

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
