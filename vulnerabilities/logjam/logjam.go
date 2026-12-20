package logjam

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
	weakDHBitThreshold  = 1024
)

const (
	signalNone       = "none"
	signalDHEExport  = "dhe_export"
	signalWeakDH512  = "weak_dh_512"
	signalWeakDH768  = "weak_dh_768"
	signalWeakDH1024 = "weak_dh_1024"
)

var exportDHESuites = []uint16{
	ftls.TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
}

// profileBuilderFunc is package-level for deterministic tests.
var profileBuilderFunc = buildProfile

// LOGJAM checks for export DHE cipher suites and weak finite-field DH group sizes (CVE-2015-4000).
type LOGJAM struct {
	Vulnerable  string `json:"vulnerable"`
	Signal      string `json:"signal,omitempty"`
	DHGroupBits int    `json:"dhGroupBits,omitempty"`
}

// Check reports vulnerable when export DHE suites or weak DH primes (<= 1024 bits) are supported.
func (l *LOGJAM) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return l.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for LOGJAM exposure using ctx.
func (l *LOGJAM) CheckContext(ctx context.Context, host, port string) error {
	profile, err := profileBuilderFunc(ctx, host, port)
	if err != nil {
		l.Vulnerable = testFailed
		l.Signal = signalNone
		l.DHGroupBits = 0

		return err
	}

	return l.CheckWithProfile(profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for LOGJAM exposure.
func (l *LOGJAM) CheckWithProfile(profile *tlsprofile.Profile) error {
	minBits := profile.MinDHGroupBits()
	l.DHGroupBits = minBits

	for _, suite := range exportDHESuites {
		if profile.SupportsCipherSuite(suite) {
			l.Vulnerable = vulnerable
			l.Signal = signalDHEExport

			return nil
		}
	}

	if minBits > 0 && minBits <= weakDHBitThreshold {
		l.Vulnerable = vulnerable
		switch {
		case minBits <= 512:
			l.Signal = signalWeakDH512
		case minBits <= 768:
			l.Signal = signalWeakDH768
		default:
			l.Signal = signalWeakDH1024
		}

		return nil
	}

	l.Vulnerable = notVulnerable
	l.Signal = signalNone

	return nil
}

func buildProfile(ctx context.Context, host, port string) (*tlsprofile.Profile, error) {
	profiler := tlsprofile.NewProfiler()

	return profiler.Build(ctx, host, port)
}
