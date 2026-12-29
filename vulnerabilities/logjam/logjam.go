package logjam

import (
	"context"
	"errors"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	defaultCheckTimeout = 15 * time.Second
	weakDHBitThreshold  = 1024
)

const (
	// SignalNone indicates no LOGJAM-related signal was detected.
	SignalNone = "none"
	// SignalDHEExport indicates export DHE cipher suite support.
	SignalDHEExport = "dhe_export"
	// SignalWeakDH512 indicates an observed DH prime <= 512 bits.
	SignalWeakDH512 = "weak_dh_512"
	// SignalWeakDH768 indicates an observed DH prime between 513 and 768 bits.
	SignalWeakDH768 = "weak_dh_768"
	// SignalWeakDH1024 indicates an observed DH prime between 769 and 1024 bits.
	SignalWeakDH1024 = "weak_dh_1024"
)

var exportDHESuites = []uint16{
	ftls.TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA,
	ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
}

var _ result.ProfileChecker = (*LOGJAM)(nil)

// LOGJAM checks for export DHE cipher suites and weak finite-field DH group sizes (CVE-2015-4000).
type LOGJAM struct {
	Vulnerable     string                 `json:"vulnerable"`
	Signal         string                 `json:"signal,omitempty"`
	DHGroupBits    int                    `json:"dhGroupBits,omitempty"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (l *LOGJAM) Status() string {
	return l.Vulnerable
}

func (l *LOGJAM) reset() {
	l.Vulnerable = ""
	l.Signal = ""
	l.DHGroupBits = 0
}

func (l *LOGJAM) checkTimeout() time.Duration {
	if l != nil && l.Timeout > 0 {
		return l.Timeout
	}

	return defaultCheckTimeout
}

func (l *LOGJAM) profileBuilder() tlsprofile.BuilderFunc {
	if l != nil && l.ProfileBuilder != nil {
		return l.ProfileBuilder
	}

	if l != nil && (l.DialContext != nil || l.StartTLS != nil || l.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: l.DialContext,
			StartTLS:    l.StartTLS,
			Timeout:     l.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check reports vulnerable when export DHE suites or weak DH primes (<= 1024 bits) are supported.
func (l *LOGJAM) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), l.checkTimeout())
	defer cancel()

	return l.CheckContext(ctx, host, port)
}

// CheckContext reports vulnerable for LOGJAM exposure using ctx.
func (l *LOGJAM) CheckContext(ctx context.Context, host, port string) error {
	l.reset()

	if host == "" || port == "" {
		l.Vulnerable = result.Error
		l.Signal = SignalNone

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		l.Vulnerable = result.Error
		l.Signal = SignalNone

		return err
	}

	profile, err := l.profileBuilder()(ctx, host, port)
	if err != nil {
		l.Vulnerable = result.Error
		l.Signal = SignalNone
		l.DHGroupBits = 0

		return err
	}

	return l.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates an already-collected TLS profile for LOGJAM exposure.
func (l *LOGJAM) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	l.reset()

	if err := ctx.Err(); err != nil {
		l.Vulnerable = result.Error
		l.Signal = SignalNone

		return err
	}

	if profile == nil {
		l.Vulnerable = result.Error
		l.Signal = SignalNone

		return errors.New("profile is required")
	}

	minBits := profile.MinDHGroupBits()
	l.DHGroupBits = minBits

	for _, suite := range exportDHESuites {
		if profile.SupportsCipherSuite(suite) {
			l.Vulnerable = result.Vulnerable
			l.Signal = SignalDHEExport

			return nil
		}
	}

	if minBits > 0 && minBits <= weakDHBitThreshold {
		l.Vulnerable = result.Vulnerable
		switch {
		case minBits <= 512:
			l.Signal = SignalWeakDH512
		case minBits <= 768:
			l.Signal = SignalWeakDH768
		default:
			l.Signal = SignalWeakDH1024
		}

		return nil
	}

	l.Vulnerable = result.NotVulnerable
	l.Signal = SignalNone

	return nil
}
