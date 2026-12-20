package tlsprofile

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/simulator"
)

const defaultProbeTimeout = 5 * time.Second

const (
	// VersionSSL20 represents SSL 2.0 for simulator-based probing.
	VersionSSL20 uint16 = 0x0002
	// VersionSSL30 represents SSL 3.0 for simulator-based probing.
	VersionSSL30 uint16 = 0x0300
)

// dialContextFunc and startTLSFunc are package-level variables so they can be replaced in tests.
var dialContextFunc = (&net.Dialer{}).DialContext
var startTLSFunc = starttls.StartTLS
var performSimulatorHandshakeFunc = simulator.PerformTLSHandshake
var performSimulatorSSLv2HandshakeFunc = simulator.PerformSSLv2Handshake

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
	// CompressionSupported reports if any probe negotiated non-null compression.
	CompressionSupported bool `json:"compressionSupported"`
	// CompressionSupportedVersions stores versions where compression was negotiated.
	CompressionSupportedVersions []uint16 `json:"compressionSupportedVersions"`
	// CompressionProbedVersions stores versions where compression probing succeeded.
	CompressionProbedVersions []uint16 `json:"compressionProbedVersions"`
	// CompressionProbeErrors stores failed compression probe errors by version.
	CompressionProbeErrors map[uint16]string `json:"compressionProbeErrors"`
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
		Host:                   host,
		Port:                   port,
		SupportedCipherSuites:  make(map[uint16][]uint16),
		VersionProbeErrors:     make(map[uint16]string),
		CompressionProbeErrors: make(map[uint16]string),
	}

	versions := []uint16{
		VersionSSL20,
		VersionSSL30,
		tls.VersionTLS10,
		tls.VersionTLS11,
		tls.VersionTLS12,
		tls.VersionTLS13,
	}

	for _, version := range versions {
		if version >= tls.VersionTLS10 {
			supported, err := probeVersion(ctx, timeout, host, port, version)
			if err != nil {
				mergeVersionError(profile.VersionProbeErrors, version, "go-tls", err)
			}

			if supported {
				profile.SupportedVersions = append(profile.SupportedVersions, version)
			}
		}
	}

	for _, version := range versions {
		supported, err := probeVersionWithSimulator(host, port, version)
		if err != nil {
			mergeVersionError(profile.VersionProbeErrors, version, "simulator", err)
		}

		if supported && !slices.Contains(profile.SupportedVersions, version) {
			profile.SupportedVersions = append(profile.SupportedVersions, version)
		}
	}

	for _, version := range profile.SupportedVersions {
		if version == VersionSSL20 {
			// SSLv2 uses 3-byte cipher specs; keep version detection only for now.
			continue
		}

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

		for _, suite := range simulatorCipherSuitesForVersion(version) {
			if slices.Contains(profile.SupportedCipherSuites[version], suite) {
				continue
			}

			supported, err := probeCipherSuiteWithSimulator(host, port, version, suite)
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

	for _, version := range profile.SupportedVersions {
		if !isCompressionProbeVersion(version) {
			continue
		}

		supported, err := probeCompressionSupport(ctx, timeout, host, port, version)
		if err != nil {
			mergeVersionError(profile.CompressionProbeErrors, version, "simulator", err)
			continue
		}

		profile.CompressionProbedVersions = append(profile.CompressionProbedVersions, version)

		if supported {
			profile.CompressionSupported = true
			profile.CompressionSupportedVersions = append(profile.CompressionSupportedVersions, version)
		}
	}

	sort.Slice(profile.SupportedVersions, func(i, j int) bool {
		return profile.SupportedVersions[i] < profile.SupportedVersions[j]
	})
	sort.Slice(profile.CompressionProbedVersions, func(i, j int) bool {
		return profile.CompressionProbedVersions[i] < profile.CompressionProbedVersions[j]
	})
	sort.Slice(profile.CompressionSupportedVersions, func(i, j int) bool {
		return profile.CompressionSupportedVersions[i] < profile.CompressionSupportedVersions[j]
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
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used in this project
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
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used in this project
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

func probeVersionWithSimulator(host, port string, version uint16) (bool, error) {
	if version == VersionSSL20 {
		target := net.JoinHostPort(host, port)
		result, err := performSimulatorSSLv2HandshakeFunc(nil, target)
		if err != nil {
			return false, err
		}

		if result == nil {
			return false, errors.New("simulator returned nil sslv2 result")
		}

		return result.Protocol == int(VersionSSL20), nil
	}

	target := net.JoinHostPort(host, port)
	result, err := performSimulatorHandshakeFunc(version, nil, nil, target)
	if err != nil {
		return false, err
	}

	if result == nil {
		return false, errors.New("simulator returned nil result")
	}

	return result.Protocol == int(version), nil
}

func probeCipherSuiteWithSimulator(host, port string, version uint16, suite uint16) (bool, error) {
	if version == VersionSSL20 {
		return false, nil
	}

	target := net.JoinHostPort(host, port)
	result, err := performSimulatorHandshakeFunc(version, []uint16{suite}, nil, target)
	if err != nil {
		return false, err
	}

	if result == nil {
		return false, errors.New("simulator returned nil result")
	}

	return result.Protocol == int(version) && result.Cipher == suite, nil
}

func handshake(ctx context.Context, timeout time.Duration, host, port string, cfg *tls.Config) error {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(host, port)

	conn, err := dialContextFunc(probeCtx, "tcp", target)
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

func mergeVersionError(errorMap map[uint16]string, version uint16, source string, err error) {
	if err == nil {
		return
	}

	formatted := source + ": " + err.Error()
	current := errorMap[version]
	if current == "" {
		errorMap[version] = formatted

		return
	}

	if strings.Contains(current, formatted) {
		return
	}

	errorMap[version] = current + "; " + formatted
}

func simulatorCipherSuitesForVersion(version uint16) []uint16 {
	if version > tls.VersionTLS12 {
		return nil
	}

	return []uint16{
		0x0003, // TLS_RSA_EXPORT_WITH_RC4_40_MD5
		0x0004, // TLS_RSA_WITH_RC4_128_MD5
		0x0005, // TLS_RSA_WITH_RC4_128_SHA
		0x0008, // TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
		0x0009, // TLS_RSA_WITH_DES_CBC_SHA
		0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
		0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
		0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
		0x0060, // TLS_RSA_EXPORT1024_WITH_RC4_56_MD5
		0x0061, // TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5
		0x0062, // TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA
		0x0064, // TLS_RSA_EXPORT1024_WITH_RC4_56_SHA
		0xC007, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
		0xC011, // TLS_ECDHE_RSA_WITH_RC4_128_SHA
		0xC012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
		0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
		0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
	}
}

func isCompressionProbeVersion(version uint16) bool {
	if version == VersionSSL20 || version > tls.VersionTLS12 {
		return false
	}

	return true
}
