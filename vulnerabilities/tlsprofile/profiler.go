package tlsprofile

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jsandas/starttls-go/starttls"
	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
)

const (
	defaultProbeTimeout = 5 * time.Second
	maxConcurrentProbes = 6
	maxCiphersPerProbe  = 64
)

// BuilderFunc builds a TLS capability profile for a target endpoint.
type BuilderFunc func(ctx context.Context, host, port string) (*Profile, error)

// Build probes the target using a default Profiler.
func Build(ctx context.Context, host, port string) (*Profile, error) {
	return NewProfiler().Build(ctx, host, port)
}

// Profiler probes a target endpoint for TLS capabilities.
type Profiler struct {
	Timeout     time.Duration
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	StartTLS    func(ctx context.Context, conn net.Conn, port string) error

	performRawTLSHandshake   func(ctx context.Context, timeout time.Duration, host, port string, version uint16, ciphers []uint16, compressions []uint8) (*rawHandshakeResult, error)
	performRawSSLv2Handshake func(ctx context.Context, timeout time.Duration, host, port string) (*rawSSLv2Result, error)
}

func (p *Profiler) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if p != nil && p.DialContext != nil {
		return p.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (p *Profiler) startTLSFunc() func(context.Context, net.Conn, string) error {
	if p != nil && p.StartTLS != nil {
		return p.StartTLS
	}

	return starttls.StartTLS
}

func (p *Profiler) rawTLSHandshakeFunc() func(context.Context, time.Duration, string, string, uint16, []uint16, []uint8) (*rawHandshakeResult, error) {
	if p != nil && p.performRawTLSHandshake != nil {
		return p.performRawTLSHandshake
	}

	return p.performRawTLSHandshakeDefault
}

func (p *Profiler) rawSSLv2HandshakeFunc() func(context.Context, time.Duration, string, string) (*rawSSLv2Result, error) {
	if p != nil && p.performRawSSLv2Handshake != nil {
		return p.performRawSSLv2Handshake
	}

	return p.performRawSSLv2HandshakeDefault
}

// Profile contains protocol and cipher support observed from a target.
type Profile struct {
	Host string `json:"host"`
	Port string `json:"port"`
	// SupportedVersions contains TLS versions that completed a handshake.
	SupportedVersions []uint16 `json:"supportedVersions"`
	// SupportedCipherSuites contains accepted suites per protocol version.
	SupportedCipherSuites map[uint16][]uint16 `json:"supportedCipherSuites"`
	// SSLv2CipherSuites contains 24-bit cipher specs advertised in an SSLv2 ServerHello.
	SSLv2CipherSuites []uint32 `json:"sslv2CipherSuites,omitempty"`
	// DHGroupBits records the smallest observed DH prime bit-length per TLS version.
	DHGroupBits map[uint16]int `json:"dhGroupBits,omitempty"`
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
	// LeafCertificate holds the server's leaf X.509 certificate captured during probing.
	LeafCertificate *x509.Certificate `json:"-"`
	// PeerCertificates holds the server's presented certificate chain captured during probing.
	PeerCertificates []*x509.Certificate `json:"-"`
}

// PublicKey returns the leaf certificate's public key, or nil if unavailable.
func (p *Profile) PublicKey() crypto.PublicKey {
	if p == nil || p.LeafCertificate == nil {
		return nil
	}

	return p.LeafCertificate.PublicKey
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

// SupportsSSLv2CipherSuite reports whether the SSLv2 ServerHello advertised suiteID.
func (p *Profile) SupportsSSLv2CipherSuite(suiteID uint32) bool {
	if p == nil {
		return false
	}

	return slices.Contains(p.SSLv2CipherSuites, suiteID)
}

// CipherSuitesForVersion returns a copy of the supported suites for a version.
func (p *Profile) CipherSuitesForVersion(version uint16) []uint16 {
	if p == nil {
		return nil
	}

	suites := p.SupportedCipherSuites[version]

	return append([]uint16(nil), suites...)
}

// MinDHGroupBits returns the smallest non-zero observed DH prime bit-length across versions.
func (p *Profile) MinDHGroupBits() int {
	if p == nil {
		return 0
	}

	minBits := 0
	for _, bits := range p.DHGroupBits {
		if bits > 0 && (minBits == 0 || bits < minBits) {
			minBits = bits
		}
	}

	return minBits
}

// NewProfiler returns a profiler with default timeout settings.
func NewProfiler() *Profiler {
	return &Profiler{Timeout: defaultProbeTimeout}
}

// Build probes the target and returns a TLS capability profile.
func (p *Profiler) Build(ctx context.Context, host, port string) (*Profile, error) {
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
		DHGroupBits:            make(map[uint16]int),
		VersionProbeErrors:     make(map[uint16]string),
		CompressionProbeErrors: make(map[uint16]string),
	}

	versions := []uint16{
		ftls.VersionSSL20,
		ftls.VersionSSL30,
		ftls.VersionTLS10,
		ftls.VersionTLS11,
		ftls.VersionTLS12,
		ftls.VersionTLS13,
	}

	anyProtocolResponse, goSupportedVersions, rawSupportedVersions, representativeErr := p.probeVersions(ctx, timeout, host, port, versions, profile)
	if len(profile.SupportedVersions) == 0 && !anyProtocolResponse {
		if representativeErr == nil {
			representativeErr = errors.New("no TLS response received")
		}

		return nil, fmt.Errorf("unable to reach TLS endpoint %s: %w", net.JoinHostPort(host, port), representativeErr)
	}

	slices.Sort(profile.SupportedVersions)

	if err := p.probeCiphers(ctx, timeout, host, port, goSupportedVersions, rawSupportedVersions, profile); err != nil {
		return nil, err
	}

	if err := p.probeCompressions(ctx, timeout, host, port, profile); err != nil {
		return nil, err
	}

	slices.Sort(profile.CompressionProbedVersions)
	slices.Sort(profile.CompressionSupportedVersions)

	return profile, nil
}

func (p *Profiler) probeVersions(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	versions []uint16,
	profile *Profile,
) (bool, map[uint16]bool, map[uint16]bool, error) {
	var (
		mu                   sync.Mutex
		wg                   sync.WaitGroup
		sem                  = make(chan struct{}, maxConcurrentProbes)
		anyProtocolResponse  bool
		goSupportedVersions  = make(map[uint16]bool)
		rawSupportedVersions = make(map[uint16]bool)
		representativeErr    error
		bestCertVersion      uint16
		bestCertFromGo       bool
	)

	recordError := func(version uint16, source string, err error) {
		mu.Lock()
		defer mu.Unlock()

		mergeVersionError(profile.VersionProbeErrors, version, source, err)
		if isProtocolResponseError(err) {
			anyProtocolResponse = true
		}

		if representativeErr == nil {
			representativeErr = err
		}
	}

	recordVersion := func(version uint16, fromGo bool, cipher uint16, dhBits int, sslv2Ciphers []uint32, certs []*x509.Certificate) {
		mu.Lock()
		defer mu.Unlock()

		anyProtocolResponse = true
		if fromGo {
			goSupportedVersions[version] = true
		} else {
			rawSupportedVersions[version] = true
		}
		if !slices.Contains(profile.SupportedVersions, version) {
			profile.SupportedVersions = append(profile.SupportedVersions, version)
		}

		if cipher != 0 && version != ftls.VersionSSL20 && version <= ftls.VersionTLS12 {
			if !slices.Contains(profile.SupportedCipherSuites[version], cipher) {
				profile.SupportedCipherSuites[version] = append(profile.SupportedCipherSuites[version], cipher)
			}
		}

		if dhBits > 0 {
			recordMinDHBits(profile.DHGroupBits, version, dhBits)
		}

		if len(sslv2Ciphers) > 0 && len(profile.SSLv2CipherSuites) == 0 {
			profile.SSLv2CipherSuites = append([]uint32(nil), sslv2Ciphers...)
		}

		if len(certs) > 0 && certs[0] != nil {
			if profile.LeafCertificate == nil || version > bestCertVersion || (version == bestCertVersion && fromGo && !bestCertFromGo) {
				bestCertVersion = version
				bestCertFromGo = fromGo
				profile.LeafCertificate = certs[0]
				profile.PeerCertificates = append([]*x509.Certificate(nil), certs...)
			}
		}
	}

	for _, version := range versions {
		if version >= ftls.VersionTLS10 {
			wg.Add(1)
			go func(ver uint16) {
				defer wg.Done()

				if !acquireSem(ctx, sem) {
					recordError(ver, "go-tls", ctx.Err())

					return
				}
				defer releaseSem(sem)

				supported, cipher, certs, err := p.probeVersion(ctx, timeout, host, port, ver)
				if err != nil {
					recordError(ver, "go-tls", err)
				}

				if supported {
					recordVersion(ver, true, cipher, 0, nil, certs)
				}
			}(version)
		}

		wg.Add(1)
		go func(ver uint16) {
			defer wg.Done()

			if !acquireSem(ctx, sem) {
				recordError(ver, "raw", ctx.Err())

				return
			}
			defer releaseSem(sem)

			supported, cipher, dhBits, sslv2Ciphers, leafCert, err := p.probeVersionRaw(ctx, timeout, host, port, ver)
			if err != nil {
				recordError(ver, "raw", err)
			}

			if supported {
				var certs []*x509.Certificate
				if leafCert != nil {
					certs = []*x509.Certificate{leafCert}
				}
				recordVersion(ver, false, cipher, dhBits, sslv2Ciphers, certs)
			}
		}(version)
	}

	wg.Wait()

	return anyProtocolResponse, goSupportedVersions, rawSupportedVersions, representativeErr
}

func (p *Profiler) probeCiphers(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	goSupportedVersions map[uint16]bool,
	rawSupportedVersions map[uint16]bool,
	profile *Profile,
) error {
	type cipherGroupJob struct {
		version uint16
		suites  []uint16
	}

	var jobs []cipherGroupJob
	for _, version := range profile.SupportedVersions {
		if version == ftls.VersionSSL20 || version > ftls.VersionTLS12 {
			continue
		}

		groups := groupCipherCandidates(candidateCipherSuitesForVersion(version), profile.SupportedCipherSuites[version])
		for _, group := range groups {
			jobs = append(jobs, cipherGroupJob{version: version, suites: group})
		}
	}

	rawResponded := make(map[uint16]bool, len(rawSupportedVersions))
	for ver, ok := range rawSupportedVersions {
		rawResponded[ver] = ok
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		sem     = make(chan struct{}, maxConcurrentProbes)
		ctxErr  error
		stopped bool
	)

	recordSuites := func(version uint16, suites []uint16, dhBits int) {
		mu.Lock()
		defer mu.Unlock()

		for _, suite := range suites {
			if !slices.Contains(profile.SupportedCipherSuites[version], suite) {
				profile.SupportedCipherSuites[version] = append(profile.SupportedCipherSuites[version], suite)
			}
		}
		if dhBits > 0 {
			recordMinDHBits(profile.DHGroupBits, version, dhBits)
		}
	}

	recordCtxErr := func(err error) {
		if err == nil {
			return
		}

		mu.Lock()
		if ctxErr == nil {
			ctxErr = err
		}
		mu.Unlock()
	}

	for _, job := range jobs {
		if err := ctx.Err(); err != nil {
			recordCtxErr(err)
			stopped = true

			break
		}

		wg.Add(1)
		go func(j cipherGroupJob) {
			defer wg.Done()

			if !acquireSem(ctx, sem) {
				recordCtxErr(ctx.Err())

				return
			}
			defer releaseSem(sem)

			discovered, dhBits, responded, err := p.probeCipherGroupRaw(ctx, timeout, host, port, j.version, j.suites)
			if responded {
				mu.Lock()
				rawResponded[j.version] = true
				mu.Unlock()
			}
			if len(discovered) > 0 {
				recordSuites(j.version, discovered, dhBits)
			}
			if err != nil {
				if parentErr := ctx.Err(); parentErr != nil {
					recordCtxErr(parentErr)
				}
			}
		}(job)
	}

	wg.Wait()

	if stopped || ctxErr != nil {
		if err := ctx.Err(); err != nil {
			return err
		}

		return ctxErr
	}

	var goJobs []cipherGroupJob
	for _, version := range profile.SupportedVersions {
		if version < ftls.VersionTLS10 || version > ftls.VersionTLS12 {
			continue
		}
		if !goSupportedVersions[version] || rawResponded[version] {
			continue
		}

		groups := groupCipherCandidates(cipherSuitesForVersion(version), profile.SupportedCipherSuites[version])
		for _, group := range groups {
			goJobs = append(goJobs, cipherGroupJob{version: version, suites: group})
		}
	}

	for _, job := range goJobs {
		if err := ctx.Err(); err != nil {
			recordCtxErr(err)
			stopped = true

			break
		}

		wg.Add(1)
		go func(j cipherGroupJob) {
			defer wg.Done()

			if !acquireSem(ctx, sem) {
				recordCtxErr(ctx.Err())

				return
			}
			defer releaseSem(sem)

			discovered, err := p.probeCipherGroupGo(ctx, timeout, host, port, j.version, j.suites)
			if len(discovered) > 0 {
				recordSuites(j.version, discovered, 0)
			}
			if err != nil {
				if parentErr := ctx.Err(); parentErr != nil {
					recordCtxErr(parentErr)
				}
			}
		}(job)
	}

	wg.Wait()

	if stopped || ctxErr != nil {
		if err := ctx.Err(); err != nil {
			return err
		}

		return ctxErr
	}

	for version := range profile.SupportedCipherSuites {
		slices.Sort(profile.SupportedCipherSuites[version])
	}

	return nil
}

func candidateCipherSuitesForVersion(version uint16) []uint16 {
	if version == ftls.VersionSSL20 || version > ftls.VersionTLS12 {
		return nil
	}

	goSuites := cipherSuitesForVersion(version)
	simSuites := simulatorCipherSuitesForVersion(version)
	seen := make(map[uint16]struct{}, len(goSuites)+len(simSuites))
	candidates := make([]uint16, 0, len(goSuites)+len(simSuites))

	for _, suite := range goSuites {
		if _, ok := seen[suite]; ok {
			continue
		}
		seen[suite] = struct{}{}
		candidates = append(candidates, suite)
	}

	for _, suite := range simSuites {
		if _, ok := seen[suite]; ok {
			continue
		}
		seen[suite] = struct{}{}
		candidates = append(candidates, suite)
	}

	return candidates
}

func groupCipherCandidates(candidates, exclude []uint16) [][]uint16 {
	if len(candidates) == 0 {
		return nil
	}

	filtered := make([]uint16, 0, len(candidates))
	for _, suite := range candidates {
		if slices.Contains(exclude, suite) {
			continue
		}
		filtered = append(filtered, suite)
	}
	if len(filtered) == 0 {
		return nil
	}

	grouped := ftls.GroupCiphersByAuth(filtered)
	auths := make([]ftls.CipherAuth, 0, len(grouped))
	for auth := range grouped {
		auths = append(auths, auth)
	}
	slices.Sort(auths)

	var batches [][]uint16
	for _, auth := range auths {
		suites := grouped[auth]
		for start := 0; start < len(suites); start += maxCiphersPerProbe {
			end := min(start+maxCiphersPerProbe, len(suites))
			batches = append(batches, append([]uint16(nil), suites[start:end]...))
		}
	}

	return batches
}

func (p *Profiler) probeCompressions(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	profile *Profile,
) error {
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		sem    = make(chan struct{}, maxConcurrentProbes)
		ctxErr error
	)

	for _, version := range profile.SupportedVersions {
		if !isCompressionProbeVersion(version) {
			continue
		}

		wg.Add(1)
		go func(ver uint16) {
			defer wg.Done()

			if !acquireSem(ctx, sem) {
				mu.Lock()
				if ctxErr == nil {
					ctxErr = ctx.Err()
				}
				mergeVersionError(profile.CompressionProbeErrors, ver, "raw", ctx.Err())
				mu.Unlock()

				return
			}
			defer releaseSem(sem)

			supported, err := p.probeCompressionSupport(ctx, timeout, host, port, ver)
			mu.Lock()
			defer mu.Unlock()

			if err != nil {
				mergeVersionError(profile.CompressionProbeErrors, ver, "raw", err)
				if parentErr := ctx.Err(); parentErr != nil {
					if ctxErr == nil {
						ctxErr = parentErr
					}
				}

				return
			}

			profile.CompressionProbedVersions = append(profile.CompressionProbedVersions, ver)
			if supported {
				profile.CompressionSupported = true
				profile.CompressionSupportedVersions = append(profile.CompressionSupportedVersions, ver)
			}
		}(version)
	}

	wg.Wait()

	if err := ctx.Err(); err != nil {
		return err
	}

	return ctxErr
}

func acquireSem(ctx context.Context, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func releaseSem(sem chan struct{}) {
	<-sem
}

func recordMinDHBits(dst map[uint16]int, version uint16, bits int) {
	if bits <= 0 {
		return
	}

	current := dst[version]
	if current == 0 || bits < current {
		dst[version] = bits
	}
}

func (p *Profiler) probeVersion(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
) (bool, uint16, []*x509.Certificate, error) {
	cfg := &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used in this project
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
		ServerName:         tlsutil.ServerNameFromHost(host),
	}

	if version <= tls.VersionTLS12 {
		cfg.CipherSuites = cipherSuitesForVersion(version)
	}

	state, err := p.handshakeState(ctx, timeout, host, port, cfg)
	if err != nil {
		return false, 0, nil, err
	}

	var certs []*x509.Certificate
	if len(state.PeerCertificates) > 0 {
		certs = append([]*x509.Certificate(nil), state.PeerCertificates...)
	}

	return true, state.CipherSuite, certs, nil
}

func (p *Profiler) probeCipherGroupGo(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
	candidates []uint16,
) ([]uint16, error) {
	if len(candidates) == 0 {
		return nil, nil
	}

	remaining := append([]uint16(nil), candidates...)
	var discovered []uint16

	for len(remaining) > 0 {
		if parentErr := ctx.Err(); parentErr != nil {
			return discovered, parentErr
		}

		cfg := &tls.Config{
			//gosec:disable G402 -- InsecureSkipVerify is intentionally used in this project
			InsecureSkipVerify: true,
			MinVersion:         version,
			MaxVersion:         version,
			ServerName:         tlsutil.ServerNameFromHost(host),
			CipherSuites:       remaining,
		}

		state, err := p.handshakeState(ctx, timeout, host, port, cfg)
		if err != nil {
			if parentErr := ctx.Err(); parentErr != nil {
				return discovered, parentErr
			}

			break
		}

		if state.Version != version || state.CipherSuite == 0 {
			break
		}

		idx := slices.Index(remaining, state.CipherSuite)
		if idx < 0 {
			break
		}

		if !slices.Contains(discovered, state.CipherSuite) {
			discovered = append(discovered, state.CipherSuite)
		}

		remaining = slices.Delete(remaining, idx, idx+1)
	}

	return discovered, nil
}

func (p *Profiler) probeVersionRaw(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
) (bool, uint16, int, []uint32, *x509.Certificate, error) {
	if version == ftls.VersionSSL20 {
		result, err := p.rawSSLv2HandshakeFunc()(ctx, timeout, host, port)
		if err != nil {
			return false, 0, 0, nil, nil, err
		}

		if result == nil {
			return false, 0, 0, nil, nil, errors.New("raw probe returned nil sslv2 result")
		}

		return result.Protocol == ftls.VersionSSL20, 0, 0, result.Ciphers, nil, nil
	}

	result, err := p.rawTLSHandshakeFunc()(ctx, timeout, host, port, version, nil, nil)
	if err != nil {
		return false, 0, 0, nil, nil, err
	}

	if result == nil {
		return false, 0, 0, nil, nil, errors.New("raw probe returned nil result")
	}

	return result.Protocol == version, result.Cipher, result.DHPrimeBits, nil, result.LeafCertificate, nil
}

func (p *Profiler) probeCipherGroupRaw(
	ctx context.Context,
	timeout time.Duration,
	host, port string,
	version uint16,
	candidates []uint16,
) ([]uint16, int, bool, error) {
	if version == ftls.VersionSSL20 || len(candidates) == 0 {
		return nil, 0, false, nil
	}

	remaining := append([]uint16(nil), candidates...)
	var (
		discovered []uint16
		minDH      int
		responded  bool
	)

	for len(remaining) > 0 {
		if parentErr := ctx.Err(); parentErr != nil {
			return discovered, minDH, responded, parentErr
		}

		result, err := p.rawTLSHandshakeFunc()(ctx, timeout, host, port, version, remaining, nil)
		if err != nil {
			if parentErr := ctx.Err(); parentErr != nil {
				return discovered, minDH, responded, parentErr
			}

			break
		}

		if result == nil {
			return discovered, minDH, responded, errors.New("raw probe returned nil result")
		}

		if result.Protocol != version || result.Cipher == 0 {
			break
		}

		idx := slices.Index(remaining, result.Cipher)
		if idx < 0 {
			break
		}

		responded = true
		if !slices.Contains(discovered, result.Cipher) {
			discovered = append(discovered, result.Cipher)
		}
		if result.DHPrimeBits > 0 && (minDH == 0 || result.DHPrimeBits < minDH) {
			minDH = result.DHPrimeBits
		}

		remaining = slices.Delete(remaining, idx, idx+1)
	}

	return discovered, minDH, responded, nil
}

func (p *Profiler) handshakeState(ctx context.Context, timeout time.Duration, host, port string, cfg *tls.Config) (tls.ConnectionState, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(host, port)

	conn, err := p.dialFunc()(probeCtx, "tcp", target)
	if err != nil {
		return tls.ConnectionState{}, err
	}

	if err = p.startTLSFunc()(probeCtx, conn, port); err != nil {
		_ = conn.Close()

		return tls.ConnectionState{}, fmt.Errorf("starttls: %w", err)
	}

	tlsConn := tls.Client(conn, cfg)
	defer tlsConn.Close()

	if err = tlsConn.HandshakeContext(probeCtx); err != nil {
		return tls.ConnectionState{}, err
	}

	return tlsConn.ConnectionState(), nil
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

	slices.Sort(ids)

	return ids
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
	if version > ftls.VersionTLS12 {
		return nil
	}

	suites := []uint16{
		// Export RSA suites
		ftls.TLS_RSA_EXPORT_WITH_RC4_40_MD5,
		ftls.TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5,
		ftls.TLS_RSA_EXPORT_WITH_DES40_CBC_SHA,
		ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_MD5,
		ftls.TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5,
		ftls.TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA,
		ftls.TLS_RSA_EXPORT1024_WITH_RC4_56_SHA,
		// Export DHE suites (LOGJAM)
		ftls.TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA,
		ftls.TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA,
		ftls.TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA,
		ftls.TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA,
		// RC4 suites
		ftls.TLS_RSA_WITH_RC4_128_MD5,
		ftls.TLS_RSA_WITH_RC4_128_SHA,
		ftls.TLS_DH_anon_EXPORT_WITH_RC4_40_MD5,
		ftls.TLS_DH_anon_WITH_RC4_128_MD5,
		ftls.TLS_DHE_DSS_WITH_RC4_128_SHA,
		ftls.TLS_PSK_WITH_RC4_128_SHA,
		ftls.TLS_RSA_PSK_WITH_RC4_128_SHA,
		ftls.TLS_ECDH_ECDSA_WITH_RC4_128_SHA,
		ftls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
		ftls.TLS_ECDH_RSA_WITH_RC4_128_SHA,
		ftls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
		ftls.TLS_ECDH_anon_WITH_RC4_128_SHA,
		// Legacy CBC & DHE suites
		ftls.TLS_RSA_WITH_DES_CBC_SHA,
		ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		ftls.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
		ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
		ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
		ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
		ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA,
		ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
		ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		ftls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		ftls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	}

	if version == ftls.VersionTLS12 {
		suites = append(suites,
			ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA256,
			ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA256,
			ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
			ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
			ftls.TLS_DHE_DSS_WITH_AES_128_GCM_SHA256,
			ftls.TLS_DHE_DSS_WITH_AES_256_GCM_SHA384,
			ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
			ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
			ftls.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		)
	}

	return suites
}

func isCompressionProbeVersion(version uint16) bool {
	return version != ftls.VersionSSL20 && version <= ftls.VersionTLS12
}
