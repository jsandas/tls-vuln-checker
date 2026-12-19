package tlsprofile

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"time"

	"github.com/jsandas/starttls-go/starttls"
)

const defaultProbeTimeout = 5 * time.Second

// startTLSFunc is a package-level variable so it can be replaced in tests.
var startTLSFunc = starttls.StartTLS

// Profiler probes a target endpoint for TLS capabilities.
type Profiler struct {
	Timeout time.Duration
}

// Profile contains protocol and cipher support observed from a target.
type Profile struct {
	Host string `json:"host"`
	Port string `json:"port"`
	// SupportedVersions contains TLS versions that completed a handshake.
	SupportedVersions []uint16 `json:"supportedVersions"`
	// SupportedCipherSuites contains accepted suites per protocol version.
	SupportedCipherSuites map[uint16][]uint16 `json:"supportedCipherSuites"`
	// VersionProbeErrors stores failed version probe errors by version.
	VersionProbeErrors map[uint16]string `json:"versionProbeErrors"`
}

// SupportsVersion reports whether the target accepted the provided TLS version.
func (p *Profile) SupportsVersion(version uint16) bool {
	if p == nil {
		return false
	}

	return slices.Contains(p.SupportedVersions, version)
}

// SupportsCipherSuite reports whether any supported protocol accepted the suite.
func (p *Profile) SupportsCipherSuite(suiteID uint16) bool {
	if p == nil {
		return false
	}

	for _, suites := range p.SupportedCipherSuites {
		if slices.Contains(suites, suiteID) {
			return true
		}
	}

	return false
}

// CipherSuitesForVersion returns a copy of the supported suites for a version.
func (p *Profile) CipherSuitesForVersion(version uint16) []uint16 {
	if p == nil {
		return nil
	}

	suites := p.SupportedCipherSuites[version]

	return append([]uint16(nil), suites...)
}

// NewProfiler returns a profiler with default timeout settings.
func NewProfiler() *Profiler {
	return &Profiler{Timeout: defaultProbeTimeout}
}

// Build probes the target and returns a TLS capability profile.
func (p *Profiler) Build(ctx context.Context, host, port string) (*Profile, error) {
	if ctx == nil {
		return nil, errors.New("context is required")
	}

	if host == "" {
		return nil, errors.New("host is required")
	}

	if port == "" {
		return nil, errors.New("port is required")
	}

	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}

	profile := &Profile{
		Host:                 host,
		Port:                 port,
		SupportedCipherSuites: make(map[uint16][]uint16),
		VersionProbeErrors:    make(map[uint16]string),
	}

	versions := []uint16{
		tls.VersionTLS10,
		tls.VersionTLS11,
		tls.VersionTLS12,
		tls.VersionTLS13,
	}

	for _, version := range versions {
		supported, err := probeVersion(ctx, timeout, host, port, version)
		if err != nil {
			profile.VersionProbeErrors[version] = err.Error()
		}

		if supported {
			profile.SupportedVersions = append(profile.SupportedVersions, version)
		}
	}

	for _, version := range profile.SupportedVersions {
		if version > tls.VersionTLS12 {
			continue
		}

		candidateSuites := cipherSuitesForVersion(version)

		for _, suite := range candidateSuites {
			supported, err := probeCipherSuite(ctx, timeout, host, port, version, suite)
			if err != nil {
				continue
			}

			if supported {
				profile.SupportedCipherSuites[version] = append(profile.SupportedCipherSuites[version], suite)
			}
		}

		sort.Slice(profile.SupportedCipherSuites[version], func(i, j int) bool {
			return profile.SupportedCipherSuites[version][i] < profile.SupportedCipherSuites[version][j]
		})
	}

	sort.Slice(profile.SupportedVersions, func(i, j int) bool {
		return profile.SupportedVersions[i] < profile.SupportedVersions[j]
	})

	return profile, nil
}

func probeVersion(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
) (bool, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
		ServerName:         serverNameFromHost(host),
	}

	if version <= tls.VersionTLS12 {
		cfg.CipherSuites = cipherSuitesForVersion(version)
	}

	err := handshake(ctx, timeout, host, port, cfg)
	if err != nil {
		return false, err
	}

	return true, nil
}

func probeCipherSuite(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
	suite uint16,
) (bool, error) {
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
		ServerName:         serverNameFromHost(host),
		CipherSuites:       []uint16{suite},
	}

	err := handshake(ctx, timeout, host, port, cfg)
	if err != nil {
		return false, nil
	}

	return true, nil
}

func handshake(ctx context.Context, timeout time.Duration, host, port string, cfg *tls.Config) error {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(host, port)
	dialer := &net.Dialer{}

	conn, err := dialer.DialContext(probeCtx, "tcp", target)
	if err != nil {
		return err
	}
	defer conn.Close()

	err = startTLSFunc(probeCtx, conn, port)
	if err != nil {
		return fmt.Errorf("starttls: %w", err)
	}

	tlsConn := tls.Client(conn, cfg)
	defer tlsConn.Close()

	err = tlsConn.HandshakeContext(probeCtx)
	if err != nil {
		return err
	}

	return nil
}

func cipherSuitesForVersion(version uint16) []uint16 {
	seen := make(map[uint16]struct{})
	ids := make([]uint16, 0)

	allSuites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	for _, suite := range allSuites {
		if !slices.Contains(suite.SupportedVersions, version) {
			continue
		}

		if _, ok := seen[suite.ID]; ok {
			continue
		}

		seen[suite.ID] = struct{}{}
		ids = append(ids, suite.ID)
	}

	sort.Slice(ids, func(i, j int) bool {
		return ids[i] < ids[j]
	})

	return ids
}

func serverNameFromHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}

	return host
}
