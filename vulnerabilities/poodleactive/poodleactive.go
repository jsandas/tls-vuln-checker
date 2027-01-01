package poodleactive

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/jsandas/starttls-go/starttls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/poodlecommon"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	// ResultNotVulnerable indicates the check completed and found no vulnerability.
	ResultNotVulnerable = result.NotVulnerable
	// ResultVulnerable indicates the check detected the target vulnerability.
	ResultVulnerable = result.Vulnerable
	// ResultError indicates the check could not complete due to an error.
	ResultError = result.Error

	defaultProfileTimeout = 15 * time.Second
	defaultProbeTimeout   = 5 * time.Second
	defaultCheckTimeout   = 15 * time.Second
	defaultReadTimeout    = 1 * time.Second
	defaultWriteTimeout   = 2 * time.Second

	alertLevelFatal uint8 = tlsutil.AlertLevelFatal
)

// OracleKind identifies which POODLE-family oracle probe to execute.
type OracleKind int

const (
	// KindPOODLETLS probes for CVE-2014-8730 (accepts valid MAC with invalid non-final padding bytes).
	KindPOODLETLS OracleKind = iota
	// KindZombiePOODLE probes for Zombie POODLE (valid-MAC padding error distinguishable from bad MAC).
	KindZombiePOODLE
	// KindGOLDENDOODLE probes for GOLDENDOODLE (invalid-MAC records leak padding validity).
	KindGOLDENDOODLE
	// KindSleepingPOODLE probes for Sleeping POODLE (padding oracle on the TLS Finished record).
	KindSleepingPOODLE
)

// String returns a human-readable name for the oracle kind.
func (k OracleKind) String() string {
	switch k {
	case KindPOODLETLS:
		return "poodle_tls"
	case KindZombiePOODLE:
		return "zombie_poodle"
	case KindGOLDENDOODLE:
		return "golden_doodle"
	case KindSleepingPOODLE:
		return "sleeping_poodle"
	default:
		return "unknown"
	}
}

// Behavior captures the server's response to one crafted CBC record probe.
type Behavior struct {
	RecordType       uint8
	AlertLevel       uint8
	AlertDescription uint8
	AlertDecrypted   bool
	ConnectionClosed bool
	TimedOut         bool
}

// Prober executes active TLS CBC padding-oracle probes with injectable dependencies.
type Prober struct {
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	StartTLS    func(ctx context.Context, conn net.Conn, port string) error
	Timeout     time.Duration
	ReadTimeout time.Duration
}

// NewProber returns a Prober configured with production networking and default timeouts.
func NewProber() *Prober {
	return &Prober{
		DialContext: (&net.Dialer{}).DialContext,
		StartTLS:    starttls.StartTLS,
		Timeout:     defaultProbeTimeout,
		ReadTimeout: defaultReadTimeout,
	}
}

func (p *Prober) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if p != nil && p.DialContext != nil {
		return p.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (p *Prober) startTLSFunc() func(context.Context, net.Conn, string) error {
	if p != nil && p.StartTLS != nil {
		return p.StartTLS
	}

	return starttls.StartTLS
}

func (p *Prober) probeTimeout() time.Duration {
	if p != nil && p.Timeout > 0 {
		return p.Timeout
	}

	return defaultProbeTimeout
}

func (p *Prober) readTimeout() time.Duration {
	if p != nil && p.ReadTimeout > 0 {
		return p.ReadTimeout
	}

	return defaultReadTimeout
}

type probeTarget struct {
	version      uint16
	cipherSuites []uint16
	useDHE       bool
}

// ProfileBuilderFunc builds a TLS capability profile for a target endpoint.
type ProfileBuilderFunc = tlsprofile.BuilderFunc

// VariantProbeFunc runs a specific POODLE-family active oracle probe.
type VariantProbeFunc func(ctx context.Context, host, port string, profile *tlsprofile.Profile, kind OracleKind) (bool, error)

// RunCheck profiles the target, verifies TLS 1.0-1.2 CBC prerequisites, and runs
// the active oracle probe for kind.
func RunCheck(
	ctx context.Context,
	host, port string,
	kind OracleKind,
	buildProfile ProfileBuilderFunc,
	probeVariant VariantProbeFunc,
) (string, error) {
	if host == "" || port == "" {
		return ResultError, errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		return ResultError, err
	}

	if buildProfile == nil {
		buildProfile = tlsprofile.Build
	}

	profileCtx := ctx
	var cancelProfile context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		profileCtx, cancelProfile = context.WithTimeout(ctx, defaultProfileTimeout)
		defer cancelProfile()
	}

	profile, err := buildProfile(profileCtx, host, port)
	if err != nil {
		return ResultError, err
	}

	probeCtx := ctx
	var cancelProbe context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		probeCtx, cancelProbe = context.WithTimeout(ctx, defaultCheckTimeout)
		defer cancelProbe()
	}

	return RunCheckWithProfile(probeCtx, profile, kind, probeVariant)
}

// RunCheckWithProfile evaluates an already-collected profile and runs the active
// oracle probe for kind when TLS 1.0-1.2 CBC suites are supported.
func RunCheckWithProfile(
	ctx context.Context,
	profile *tlsprofile.Profile,
	kind OracleKind,
	probeVariant VariantProbeFunc,
) (string, error) {
	if err := ctx.Err(); err != nil {
		return ResultError, err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		return ResultError, errors.New("valid TLS profile with host and port is required")
	}

	if !poodlecommon.HasTLSCBCSupport(profile) {
		return ResultNotVulnerable, nil
	}

	if probeVariant == nil {
		probeVariant = DefaultVariantProbe
	}

	detected, err := probeVariant(ctx, profile.Host, profile.Port, profile, kind)
	if err != nil {
		return ResultError, err
	}

	if detected {
		return ResultVulnerable, nil
	}

	return ResultNotVulnerable, nil
}

// DefaultVariantProbe executes the active probe for kind using the default Prober.
func DefaultVariantProbe(ctx context.Context, host, port string, profile *tlsprofile.Profile, kind OracleKind) (bool, error) {
	return NewProber().CheckVariant(ctx, host, port, profile, kind)
}

// CheckPaddingOracle probes for any ApplicationData POODLE-family oracle
// (POODLE-TLS, GOLDENDOODLE, or Zombie POODLE) using decrypted TLS alerts.
func CheckPaddingOracle(host, port string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return CheckPaddingOracleContext(ctx, host, port)
}

// CheckPaddingOracleContext probes for any ApplicationData POODLE-family oracle using ctx.
func CheckPaddingOracleContext(ctx context.Context, host, port string) (bool, error) {
	prober := NewProber()
	for _, kind := range []OracleKind{KindPOODLETLS, KindGOLDENDOODLE, KindZombiePOODLE} {
		detected, err := prober.CheckVariant(ctx, host, port, nil, kind)
		if err != nil {
			return false, err
		}

		if detected {
			return true, nil
		}
	}

	return false, nil
}

// CheckVariant runs the differentiated active probe for kind.
func (p *Prober) CheckVariant(
	ctx context.Context,
	host, port string,
	profile *tlsprofile.Profile,
	kind OracleKind,
) (bool, error) {
	switch kind {
	case KindPOODLETLS:
		return p.CheckPOODLETLS(ctx, host, port, profile)
	case KindZombiePOODLE:
		return p.CheckZombiePOODLE(ctx, host, port, profile)
	case KindGOLDENDOODLE:
		return p.CheckGOLDENDOODLE(ctx, host, port, profile)
	case KindSleepingPOODLE:
		return p.CheckSleepingPOODLE(ctx, host, port, profile)
	default:
		return false, fmt.Errorf("unknown poodle oracle kind: %d", kind)
	}
}

// CheckPOODLETLS tests CVE-2014-8730 by sending a record with a valid MAC and
// corrupted non-final padding bytes and checking whether the server accepts it.
func (p *Prober) CheckPOODLETLS(ctx context.Context, host, port string, profile *tlsprofile.Profile) (bool, error) {
	targets := selectProbeTargets(profile)

	validMACBadPad, pinned, err := p.runAppDataWithFallback(ctx, host, port, targets, VectorValidMACInvalidPadBytes)
	if err != nil {
		return false, err
	}

	if isFatalAlert(validMACBadPad) {
		return false, nil
	}

	badMACValidPad, _, err := p.runAppDataProbe(ctx, host, port, pinned, VectorInvalidMACValidPad)
	if err != nil {
		return false, err
	}

	if validMACBadPad.RecordType == tlsRecordTypeApplicationData &&
		behaviorSignature(validMACBadPad) != behaviorSignature(badMACValidPad) {
		return true, nil
	}

	validResp, _, err := p.runAppDataProbe(ctx, host, port, pinned, VectorValid)
	if err != nil {
		return false, err
	}

	acceptedLikeValid := !isFatalAlert(validMACBadPad) &&
		behaviorSignature(validMACBadPad) == behaviorSignature(validResp)
	badMACRejected := isFatalAlert(badMACValidPad) || badMACValidPad.ConnectionClosed

	return acceptedLikeValid && badMACRejected &&
		behaviorSignature(validMACBadPad) != behaviorSignature(badMACValidPad), nil
}

// CheckZombiePOODLE detects servers whose rejection behavior for valid-MAC +
// invalid-padding records differs from both invalid-MAC probes.
func (p *Prober) CheckZombiePOODLE(ctx context.Context, host, port string, profile *tlsprofile.Profile) (bool, error) {
	targets := selectProbeTargets(profile)

	validMACBadPad, pinned, err := p.runAppDataWithFallback(ctx, host, port, targets, VectorValidMACInvalidPadBytes)
	if err != nil {
		return false, err
	}

	// Acceptance of valid-MAC + bad-padding as application data is POODLE-TLS, not Zombie POODLE.
	if validMACBadPad.RecordType == tlsRecordTypeApplicationData {
		return false, nil
	}

	badMACValidPad, _, err := p.runAppDataProbe(ctx, host, port, pinned, VectorInvalidMACValidPad)
	if err != nil {
		return false, err
	}

	badMACBadPad, _, err := p.runAppDataProbe(ctx, host, port, pinned, VectorInvalidMACInvalidPadBytes)
	if err != nil {
		return false, err
	}

	if validMACBadPad.TimedOut {
		validResp, _, validErr := p.runAppDataProbe(ctx, host, port, pinned, VectorValid)
		if validErr != nil {
			return false, validErr
		}

		// Silent acceptance matching a valid record is POODLE-TLS, not a Zombie POODLE rejection oracle.
		if validResp.TimedOut {
			return false, nil
		}
	}

	sigValidMACBadPad := behaviorSignature(validMACBadPad)

	return sigValidMACBadPad != behaviorSignature(badMACValidPad) &&
		sigValidMACBadPad != behaviorSignature(badMACBadPad), nil
}

// CheckGOLDENDOODLE detects servers that leak padding validity even when the
// record MAC is invalid.
func (p *Prober) CheckGOLDENDOODLE(ctx context.Context, host, port string, profile *tlsprofile.Profile) (bool, error) {
	targets := selectProbeTargets(profile)

	badMACValidPad, pinned, err := p.runAppDataWithFallback(ctx, host, port, targets, VectorInvalidMACValidPad)
	if err != nil {
		return false, err
	}

	badMACBadPadBytes, _, err := p.runAppDataProbe(ctx, host, port, pinned, VectorInvalidMACInvalidPadBytes)
	if err != nil {
		return false, err
	}

	badMACBadPadLen, _, err := p.runAppDataProbe(ctx, host, port, pinned, VectorInvalidMACInvalidPadLen)
	if err != nil {
		return false, err
	}

	sigValidPad := behaviorSignature(badMACValidPad)

	return sigValidPad != behaviorSignature(badMACBadPadBytes) ||
		sigValidPad != behaviorSignature(badMACBadPadLen), nil
}

// CheckSleepingPOODLE probes the TLS Finished handshake record for padding
// acceptance or MAC-vs-padding error side channels.
func (p *Prober) CheckSleepingPOODLE(ctx context.Context, host, port string, profile *tlsprofile.Profile) (bool, error) {
	targets := selectProbeTargets(profile)

	finValidMACBadPad, pinned, err := p.runFinishedWithFallback(ctx, host, port, targets, VectorValidMACInvalidPadBytes)
	if err != nil {
		return false, err
	}

	finBadMACValidPad, _, err := p.runFinishedProbe(ctx, host, port, pinned, VectorInvalidMACValidPad)
	if err != nil {
		return false, err
	}

	if isFinishedAccepted(finValidMACBadPad) && !isFinishedAccepted(finBadMACValidPad) {
		return true, nil
	}

	if behaviorSignature(finValidMACBadPad) != behaviorSignature(finBadMACValidPad) {
		return true, nil
	}

	finBadMACBadPadBytes, _, err := p.runFinishedProbe(ctx, host, port, pinned, VectorInvalidMACInvalidPadBytes)
	if err != nil {
		return false, err
	}

	finBadMACBadPadLen, _, err := p.runFinishedProbe(ctx, host, port, pinned, VectorInvalidMACInvalidPadLen)
	if err != nil {
		return false, err
	}

	sigBadMACValidPad := behaviorSignature(finBadMACValidPad)

	return sigBadMACValidPad != behaviorSignature(finBadMACBadPadBytes) ||
		sigBadMACValidPad != behaviorSignature(finBadMACBadPadLen), nil
}

func selectProbeTargets(profile *tlsprofile.Profile) []probeTarget {
	versions := []uint16{tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}

	if profile == nil {
		targets := make([]probeTarget, 0, len(versions)*2)
		for _, v := range versions {
			targets = append(targets, probeTarget{
				version:      v,
				cipherSuites: GoSupportedCBCSuitesForVersion(v),
			})
		}
		for _, v := range versions {
			targets = append(targets, probeTarget{
				version:      v,
				cipherSuites: dheSupportedCBCSuitesForVersion(v),
				useDHE:       true,
			})
		}

		return targets
	}

	var matched []probeTarget
	var fallback []probeTarget

	for _, v := range versions {
		if !profile.SupportsVersion(v) {
			continue
		}

		goSuites := GoSupportedCBCSuitesForVersion(v)
		dheSuites := dheSupportedCBCSuitesForVersion(v)
		fallback = append(fallback,
			probeTarget{
				version:      v,
				cipherSuites: goSuites,
			},
			probeTarget{
				version:      v,
				cipherSuites: dheSuites,
				useDHE:       true,
			},
		)

		profileSuites := profile.CipherSuitesForVersion(v)
		var commonGo []uint16
		for _, s := range goSuites {
			if slices.Contains(profileSuites, s) {
				commonGo = append(commonGo, s)
			}
		}
		if len(commonGo) > 0 {
			matched = append(matched, probeTarget{
				version:      v,
				cipherSuites: commonGo,
			})
		}

		var commonDHE []uint16
		for _, s := range dheSuites {
			if slices.Contains(profileSuites, s) {
				commonDHE = append(commonDHE, s)
			}
		}
		if len(commonDHE) > 0 {
			matched = append(matched, probeTarget{
				version:      v,
				cipherSuites: commonDHE,
				useDHE:       true,
			})
		}
	}

	if len(matched) > 0 {
		return matched
	}

	if len(fallback) > 0 {
		return fallback
	}

	return selectProbeTargets(nil)
}

func (p *Prober) runAppDataWithFallback(
	ctx context.Context,
	host, port string,
	targets []probeTarget,
	vector ProbeVector,
) (Behavior, probeTarget, error) {
	var lastErr error

	for _, target := range targets {
		behavior, pinned, err := p.runAppDataProbe(ctx, host, port, target, vector)
		if err == nil {
			return behavior, pinned, nil
		}

		lastErr = err
		if ctx.Err() != nil {
			return Behavior{}, probeTarget{}, err
		}
	}

	if lastErr == nil {
		lastErr = errors.New("no compatible tls cbc probe targets available")
	}

	return Behavior{}, probeTarget{}, lastErr
}

func (p *Prober) runFinishedWithFallback(
	ctx context.Context,
	host, port string,
	targets []probeTarget,
	vector ProbeVector,
) (Behavior, probeTarget, error) {
	var lastErr error

	for _, target := range targets {
		behavior, pinned, err := p.runFinishedProbe(ctx, host, port, target, vector)
		if err == nil {
			return behavior, pinned, nil
		}

		lastErr = err
		if ctx.Err() != nil {
			return Behavior{}, probeTarget{}, err
		}
	}

	if lastErr == nil {
		lastErr = errors.New("no compatible tls cbc probe targets available")
	}

	return Behavior{}, probeTarget{}, lastErr
}

func (p *Prober) runAppDataProbe(
	ctx context.Context,
	host, port string,
	target probeTarget,
	vector ProbeVector,
) (Behavior, probeTarget, error) {
	if err := ctx.Err(); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	probeCtx, cancel := context.WithTimeout(ctx, p.probeTimeout())
	defer cancel()

	rawConn, err := p.dialFunc()(probeCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return Behavior{}, probeTarget{}, err
	}
	defer rawConn.Close()

	if err = p.startTLSFunc()(probeCtx, rawConn, port); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	var (
		version uint16
		suite   uint16
		session *cbcSession
	)

	if target.useDHE {
		dheConn := dhetls.Client(rawConn, dhetls.Config{
			MinVersion:           target.version,
			MaxVersion:           target.version,
			ServerName:           tlsutil.ServerNameFromHost(host),
			CipherSuites:         target.cipherSuites,
			ExtendedMasterSecret: true,
		})
		if err = dheConn.HandshakeContext(probeCtx); err != nil {
			return Behavior{}, probeTarget{}, err
		}

		version = dheConn.Version()
		suite = dheConn.CipherSuite()
		session, err = newCBCSession(version, suite, dheConn.MasterSecret(), dheConn.ClientRandom(), dheConn.ServerRandom())
		if err != nil {
			return Behavior{}, probeTarget{}, err
		}
		session.syncPostHandshakeState(dheConn.ClientSeq(), dheConn.ServerSeq(), dheConn.ClientLastCipherTail(), dheConn.ServerLastCipherTail())
	} else {
		var keyLog tlsutil.LockedBuffer
		tap := &handshakeTapConn{Conn: rawConn}

		cfg := &tls.Config{
			//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
			InsecureSkipVerify: true,
			MinVersion:         target.version,
			MaxVersion:         target.version,
			ServerName:         tlsutil.ServerNameFromHost(host),
			CipherSuites:       target.cipherSuites,
			KeyLogWriter:       &keyLog,
		}

		tlsConn := tls.Client(tap, cfg)
		if err = tlsConn.HandshakeContext(probeCtx); err != nil {
			return Behavior{}, probeTarget{}, err
		}

		if !tap.gotServerHello {
			return Behavior{}, probeTarget{}, errors.New("server hello was not captured during handshake")
		}

		clientRandom, masterSecret, parseErr := tlsutil.ParseKeyLogMasterSecret(keyLog.Bytes())
		if parseErr != nil {
			return Behavior{}, probeTarget{}, parseErr
		}

		state := tlsConn.ConnectionState()
		version = state.Version
		suite = state.CipherSuite

		session, err = newCBCSession(version, suite, masterSecret, clientRandom, tap.serverRandom)
		if err != nil {
			return Behavior{}, probeTarget{}, err
		}

		session.syncPostHandshakeState(tap.clientSeq, tap.serverSeq, tap.clientLastCipherTail, tap.serverLastCipherTail)
	}

	crafted, err := session.encryptRecord(tlsRecordTypeApplicationData, []byte("GET / HTTP/1.0\r\n\r\n"), vector)
	if err != nil {
		return Behavior{}, probeTarget{}, err
	}

	if err = tlsutil.ApplyWriteDeadline(probeCtx, rawConn, defaultWriteTimeout); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	if _, err = rawConn.Write(crafted); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	if err = tlsutil.ApplyReadDeadline(probeCtx, rawConn, p.readTimeout()); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	behavior, err := readServerBehavior(rawConn, session, true)
	if err != nil {
		return Behavior{}, probeTarget{}, err
	}

	pinned := probeTarget{
		version:      version,
		cipherSuites: []uint16{suite},
		useDHE:       target.useDHE,
	}

	return behavior, pinned, nil
}

func (p *Prober) runFinishedProbe(
	ctx context.Context,
	host, port string,
	target probeTarget,
	vector ProbeVector,
) (Behavior, probeTarget, error) {
	if err := ctx.Err(); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	probeCtx, cancel := context.WithTimeout(ctx, p.probeTimeout())
	defer cancel()

	rawConn, err := p.dialFunc()(probeCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return Behavior{}, probeTarget{}, err
	}
	defer rawConn.Close()

	if err = p.startTLSFunc()(probeCtx, rawConn, port); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	var (
		negotiatedVersion uint16
		negotiatedSuite   uint16
	)

	if target.useDHE {
		dheConn := dhetls.Client(rawConn, dhetls.Config{
			MinVersion:           target.version,
			MaxVersion:           target.version,
			ServerName:           tlsutil.ServerNameFromHost(host),
			CipherSuites:         target.cipherSuites,
			ExtendedMasterSecret: true,
			EncryptFinished: func(params dhetls.HandshakeParams, finishedPlaintext []byte) ([]byte, error) {
				session, sessErr := newCBCSession(params.Version, params.CipherSuite, params.MasterSecret, params.ClientRandom, params.ServerRandom)
				if sessErr != nil {
					return nil, sessErr
				}
				negotiatedVersion = params.Version
				negotiatedSuite = params.CipherSuite

				return session.encryptRecord(tlsRecordTypeHandshake, finishedPlaintext, vector)
			},
		})
		if err = dheConn.HandshakeContext(probeCtx); err != nil {
			return Behavior{}, probeTarget{}, err
		}
	} else {
		var keyLog tlsutil.LockedBuffer
		var interceptErr error

		tap := &handshakeTapConn{Conn: rawConn}
		tap.interceptFinished = func(recType uint8, recBody []byte) ([]byte, error) {
			if !tap.gotServerHello {
				interceptErr = errors.New("server hello was not captured before finished")

				return nil, interceptErr
			}

			clientRandom, masterSecret, parseErr := tlsutil.ParseKeyLogMasterSecret(keyLog.Bytes())
			if parseErr != nil {
				interceptErr = parseErr

				return nil, interceptErr
			}

			session, sessErr := newCBCSession(tap.serverVersion, tap.cipherSuite, masterSecret, clientRandom, tap.serverRandom)
			if sessErr != nil {
				interceptErr = sessErr

				return nil, interceptErr
			}

			origClientIV := append([]byte(nil), session.clientIV...)

			finishedPlaintext, decErr := session.decryptClientRecord(recType, recBody)
			if decErr != nil {
				interceptErr = fmt.Errorf("decrypt client finished: %w", decErr)

				return nil, interceptErr
			}

			session.clientSeq = 0
			copy(session.clientIV, origClientIV)

			crafted, encErr := session.encryptRecord(recType, finishedPlaintext, vector)
			if encErr != nil {
				interceptErr = encErr

				return nil, interceptErr
			}

			negotiatedVersion = tap.serverVersion
			negotiatedSuite = tap.cipherSuite

			return crafted, nil
		}

		cfg := &tls.Config{
			//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
			InsecureSkipVerify: true,
			MinVersion:         target.version,
			MaxVersion:         target.version,
			ServerName:         tlsutil.ServerNameFromHost(host),
			CipherSuites:       target.cipherSuites,
			KeyLogWriter:       &keyLog,
		}

		tlsConn := tls.Client(tap, cfg)
		err = tlsConn.HandshakeContext(probeCtx)
		if !tap.intercepted {
			if interceptErr != nil {
				return Behavior{}, probeTarget{}, interceptErr
			}

			if err != nil {
				return Behavior{}, probeTarget{}, err
			}

			return Behavior{}, probeTarget{}, errors.New("client finished record was not intercepted")
		}

		if err != nil && !errors.Is(err, errFinishedIntercepted) {
			return Behavior{}, probeTarget{}, err
		}
	}

	if err = tlsutil.ApplyReadDeadline(probeCtx, rawConn, p.readTimeout()); err != nil {
		return Behavior{}, probeTarget{}, err
	}

	// Server has not sent ChangeCipherSpec yet, so rejection alerts are plaintext.
	behavior, err := readServerBehavior(rawConn, nil, false)
	if err != nil {
		return Behavior{}, probeTarget{}, err
	}

	pinned := probeTarget{
		version:      negotiatedVersion,
		cipherSuites: []uint16{negotiatedSuite},
		useDHE:       target.useDHE,
	}

	return behavior, pinned, nil
}

func readServerBehavior(conn net.Conn, session *cbcSession, encrypted bool) (Behavior, error) {
	var behavior Behavior

	recType, _, body, err := tlsutil.ReadTLSRecord(conn)
	if err != nil {
		if tlsutil.IsTimeoutError(err) {
			behavior.TimedOut = true

			return behavior, nil
		}

		if tlsutil.IsConnectionClosed(err) {
			behavior.ConnectionClosed = true

			return behavior, nil
		}

		return Behavior{}, err
	}

	behavior.RecordType = recType

	if encrypted && session != nil {
		if behavior.RecordType == tlsRecordTypeAlert && len(body) == 2 {
			behavior.AlertLevel = body[0]
			behavior.AlertDescription = body[1]
			behavior.AlertDecrypted = false

			return behavior, nil
		}

		plaintext, err := session.decryptServerRecord(behavior.RecordType, body)
		if err != nil {
			if behavior.RecordType == tlsRecordTypeAlert {
				return Behavior{}, fmt.Errorf("decrypt server alert: %w", err)
			}

			return behavior, nil
		}

		if behavior.RecordType == tlsRecordTypeAlert && len(plaintext) >= 2 {
			behavior.AlertLevel = plaintext[0]
			behavior.AlertDescription = plaintext[1]
			behavior.AlertDecrypted = true
		}

		return behavior, nil
	}

	if behavior.RecordType == tlsRecordTypeAlert && len(body) >= 2 {
		behavior.AlertLevel = body[0]
		behavior.AlertDescription = body[1]
	}

	return behavior, nil
}

func isFatalAlert(b Behavior) bool {
	return b.RecordType == tlsRecordTypeAlert && b.AlertLevel == alertLevelFatal
}

func isFinishedAccepted(b Behavior) bool {
	return b.RecordType == tlsRecordTypeChangeCipherSpec || b.RecordType == tlsRecordTypeHandshake
}

func behaviorSignature(b Behavior) string {
	if b.TimedOut {
		return "timeout"
	}

	if b.ConnectionClosed {
		return "closed"
	}

	return strconv.Itoa(int(b.RecordType)) + ":" +
		strconv.Itoa(int(b.AlertLevel)) + ":" +
		strconv.Itoa(int(b.AlertDescription))
}
