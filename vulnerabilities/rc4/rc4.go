package rc4

import (
	"context"
	"time"

	"github.com/jsandas/tls-vuln-checker/vulnerabilities/tlsprofile"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

var rc4Suites = []uint16{
	0x0004, // TLS_RSA_WITH_RC4_128_MD5
	0x0005, // TLS_RSA_WITH_RC4_128_SHA
	0xC007, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
	0xC011, // TLS_ECDHE_RSA_WITH_RC4_128_SHA
}

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// RC4 checks for RC4 cipher suite support.
type RC4 struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when the server supports any RC4 TLS suite.
func (r *RC4) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		r.Vulnerable = testFailed

		return err
	}

	for _, suite := range rc4Suites {
		if profile.SupportsCipherSuite(suite) {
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
