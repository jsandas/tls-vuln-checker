package ccs

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"slices"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

/*
CCS Injection vulnerability in OpenSSL (CVE-2014-0224)
OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h
does not properly restrict processing of ChangeCipherSpec messages,
which allows man-in-the-middle attackers to trigger use of a zero
length master key in certain OpenSSL-to-OpenSSL communications, and
consequently hijack sessions or obtain sensitive information, via
a crafted TLS handshake, aka the "CCS Injection" vulnerability.

CVE-2014-0224 affects SSL 3.0, TLS 1.0, TLS 1.1, and TLS 1.2.
*/

const (
	defaultCheckTimeout = 15 * time.Second
	ccsReadTimeout      = 1 * time.Second
)

var candidateVersions = []uint16{
	ftls.VersionTLS12,
	ftls.VersionTLS11,
	ftls.VersionTLS10,
	ftls.VersionSSL30,
}

var staticRSASuitesTLS12 = []uint16{
	ftls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA256,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_RSA_WITH_RC4_128_SHA,
}

var staticRSASuitesLegacy = []uint16{
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_RSA_WITH_RC4_128_SHA,
}

var _ result.ProfileChecker = (*CCSInjection)(nil)

// CCSInjection checks for OpenSSL CCS Injection (CVE-2014-0224).
type CCSInjection struct {
	Vulnerable     string                 `json:"vulnerable"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	StartTLS       result.StartTLSFunc    `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (ccs *CCSInjection) Status() string {
	return ccs.Vulnerable
}

func (ccs *CCSInjection) reset() {
	ccs.Vulnerable = ""
}

func (ccs *CCSInjection) checkTimeout() time.Duration {
	if ccs != nil && ccs.Timeout > 0 {
		return ccs.Timeout
	}

	return defaultCheckTimeout
}

func (ccs *CCSInjection) profileBuilderFunc() tlsprofile.BuilderFunc {
	if ccs != nil && ccs.ProfileBuilder != nil {
		return ccs.ProfileBuilder
	}

	if ccs != nil && (ccs.DialContext != nil || ccs.StartTLS != nil || ccs.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: ccs.DialContext,
			StartTLS:    ccs.StartTLS,
			Timeout:     ccs.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check tests for CCS Injection vulnerability (CVE-2014-0224).
func (ccs *CCSInjection) Check(host string, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), ccs.checkTimeout())
	defer cancel()

	return ccs.CheckContext(ctx, host, port)
}

// CheckContext tests for CCS Injection vulnerability (CVE-2014-0224) using ctx.
func (ccs *CCSInjection) CheckContext(ctx context.Context, host string, port string) error {
	ccs.reset()

	if host == "" || port == "" {
		ccs.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	profile, err := ccs.profileBuilderFunc()(ctx, host, port)
	if err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	return ccs.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates profile and probes pre-TLS-1.3 versions for CCS Injection.
func (ccs *CCSInjection) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	ccs.reset()

	if err := ctx.Err(); err != nil {
		ccs.Vulnerable = result.Error

		return err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		ccs.Vulnerable = result.Error

		return errors.New("valid TLS profile with host and port is required")
	}

	var versions []uint16
	for _, ver := range candidateVersions {
		if profile.SupportsVersion(ver) {
			versions = append(versions, ver)
		}
	}

	if len(versions) == 0 {
		ccs.Vulnerable = result.NotVulnerable

		return nil
	}

	for _, ver := range versions {
		suites := selectCipherSuites(profile, ver)
		status, handshakeDone, err := ccs.probeVersion(ctx, profile.Host, profile.Port, ver, suites)
		if err != nil {
			ccs.Vulnerable = result.Error

			return err
		}

		if status == result.Vulnerable {
			ccs.Vulnerable = result.Vulnerable

			return nil
		}

		if handshakeDone {
			ccs.Vulnerable = status

			return nil
		}
	}

	ccs.Vulnerable = result.NotVulnerable

	return nil
}

func defaultStaticRSASuites(version uint16) []uint16 {
	if version == ftls.VersionTLS12 {
		return append([]uint16(nil), staticRSASuitesTLS12...)
	}

	return append([]uint16(nil), staticRSASuitesLegacy...)
}

func selectCipherSuites(profile *tlsprofile.Profile, version uint16) []uint16 {
	defaults := defaultStaticRSASuites(version)
	profSuites := profile.CipherSuitesForVersion(version)
	if len(profSuites) == 0 {
		return defaults
	}

	// Prefer static RSA suites when supported so servers with
	// ssl_prefer_server_ciphers on do not pick ECDHE/DHE instead.
	var rsaSuites []uint16
	for _, suite := range defaults {
		if slices.Contains(profSuites, suite) {
			rsaSuites = append(rsaSuites, suite)
		}
	}

	if len(rsaSuites) > 0 {
		return rsaSuites
	}

	return profSuites
}

func (ccs *CCSInjection) probeVersion(
	ctx context.Context,
	host, port string,
	version uint16,
	suites []uint16,
) (string, bool, error) {
	conn, err := tlsutil.DialAndStartTLS(ctx, ccs.DialContext, ccs.StartTLS, host, port)
	if err != nil {
		return result.Error, false, err
	}
	defer conn.Close()

	clientHello, err := buildClientHello(host, version, suites)
	if err != nil {
		return result.Error, false, err
	}

	if _, err = conn.Write(clientHello); err != nil {
		return result.Error, false, err
	}

	negotiatedVersion := version
	hr := tlsutil.NewHandshakeReader(conn)
	serverHelloDone := false

	for !serverHelloDone {
		msg, readErr := hr.Next()
		if readErr != nil {
			var alertErr *tlsutil.AlertError
			if errors.As(readErr, &alertErr) {
				// Server rejected the handshake (e.g., protocol_version or handshake_failure).
				return result.NotVulnerable, false, nil
			}

			if tlsutil.IsConnectionClosed(readErr) {
				// Server closed before sending ServerHelloDone — unable to probe this version.
				return result.NotVulnerable, false, nil
			}

			return result.Error, false, readErr
		}

		switch msg.Type {
		case ftls.TypeServerHello:
			sh := &ftls.ServerHelloMsg{}
			if sh.Unmarshal(msg.Raw) && sh.Vers != 0 {
				negotiatedVersion = sh.Vers
			}
		case ftls.TypeServerHelloDone:
			serverHelloDone = true
		}
	}

	status, err := runCCSStepMachine(ctx, conn, negotiatedVersion)
	if err != nil {
		return result.Error, true, err
	}

	return status, true, nil
}

// runCCSStepMachine sends up to two premature ChangeCipherSpec records using
// the negotiated TLS record version and interprets the server's responses.
//
// Decision logic:
//   - Any fatal alert (any description) → server actively rejected the CCS → not vulnerable.
//   - Connection closed → server dropped the connection on bad input → not vulnerable.
//   - Handshake / CCS / AppData record → server processed the CCS and continued
//     the handshake → conclusively vulnerable.
//   - No response (timeout) → server silently accepted CCS #1 and switched to
//     encrypted mode. A second CCS is sent; ANY response (including a fatal alert
//     from the now-confused server) confirms the vulnerability.
//   - Warning-level alert → ambiguous; send a second CCS for confirmation.
func runCCSStepMachine(ctx context.Context, conn net.Conn, recordVersion uint16) (string, error) {
	ccsMessage, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeChangeCipherSpec, recordVersion, []byte{0x01})
	if err != nil {
		return result.Error, err
	}

	if _, err = conn.Write(ccsMessage); err != nil {
		return result.Error, err
	}

	if err = tlsutil.ApplyReadDeadline(ctx, conn, ccsReadTimeout); err != nil {
		return result.Error, err
	}

	// ccs1TimedOut tracks whether CCS #1 went unanswered. When true, any response
	// to CCS #2 is a vulnerable signature (the server entered encrypted mode).
	ccs1TimedOut := false

	recType, _, body, err := tlsutil.ReadTLSRecord(conn)
	if err == nil {
		if isFatalAlert(recType, body) {
			return result.NotVulnerable, nil
		}

		if isContinuationRecord(recType) {
			return result.Vulnerable, nil
		}
		// Warning-level alert: ambiguous — fall through to second probe.
	} else {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result.Error, ctxErr
		}

		switch {
		case tlsutil.IsConnectionClosed(err):
			return result.NotVulnerable, nil
		case tlsutil.IsTimeoutError(err):
			ccs1TimedOut = true
		default:
			return result.Error, err
		}
	}

	// Reset per-probe read deadline before the second write while preserving ctx's deadline.
	if err = tlsutil.ResetReadDeadline(ctx, conn); err != nil {
		return result.Error, err
	}

	if _, err = conn.Write(ccsMessage); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result.Error, ctxErr
		}

		if tlsutil.IsConnectionClosed(err) {
			if ccs1TimedOut {
				return result.Vulnerable, nil
			}

			return result.NotVulnerable, nil
		}

		return result.Error, err
	}

	if err = tlsutil.ApplyReadDeadline(ctx, conn, ccsReadTimeout); err != nil {
		return result.Error, err
	}

	recType, _, body, err = tlsutil.ReadTLSRecord(conn)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return result.Error, ctxErr
		}

		switch {
		case tlsutil.IsConnectionClosed(err):
			if ccs1TimedOut {
				return result.Vulnerable, nil
			}

			return result.NotVulnerable, nil
		case tlsutil.IsTimeoutError(err):
			// Heuristic: both CCS records went unanswered, which matches a server
			// that accepted them silently. Servers that simply ignore CCS may be
			// misreported; this mirrors the behavior of common scanners.
			return result.Vulnerable, nil
		default:
			return result.Error, err
		}
	}

	if isFatalAlert(recType, body) {
		if ccs1TimedOut {
			// Fatal alert after a silent CCS #1 means the server entered encrypted
			// mode and is now failing to decrypt CCS #2 — conclusively vulnerable.
			return result.Vulnerable, nil
		}

		return result.NotVulnerable, nil
	}

	// Any other response (continuation record or warning) after CCS #2 — vulnerable.
	return result.Vulnerable, nil
}

// isFatalAlert returns true for any fatal-level alert record, regardless of
// the alert description. Patched implementations may send unexpected_message (10),
// record_overflow (70), decode_error (50), or other codes.
func isFatalAlert(recType uint8, body []byte) bool {
	return recType == tlsutil.RecordTypeAlert && len(body) >= 2 &&
		body[0] == tlsutil.AlertLevelFatal
}

// isContinuationRecord returns true when the server responded to the premature
// CCS with a record that implies it processed the message and continued the
// handshake state machine — a conclusive sign of vulnerability.
func isContinuationRecord(recType uint8) bool {
	return recType == tlsutil.RecordTypeHandshake ||
		recType == tlsutil.RecordTypeChangeCipherSpec ||
		recType == tlsutil.RecordTypeApplicationData
}

func buildClientHello(host string, version uint16, suites []uint16) ([]byte, error) {
	if len(suites) == 0 {
		suites = defaultStaticRSASuites(version)
	}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	msg := &ftls.ClientHelloMsg{
		Vers:               version,
		Random:             random,
		SessionId:          []byte{},
		CipherSuites:       suites,
		CompressionMethods: []uint8{ftls.CompressionNone},
	}

	if version >= ftls.VersionTLS10 {
		msg.ServerName = tlsutil.ServerNameFromHost(host)
		msg.SecureRenegotiationSupported = true
		msg.SupportedPoints = []uint8{ftls.PointFormatUncompressed}
		msg.SupportedCurves = []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521}
	}

	if version == ftls.VersionTLS12 {
		msg.SupportedSignatureAlgorithms = []ftls.SignatureScheme{
			ftls.PSSWithSHA256, ftls.ECDSAWithP256AndSHA256, ftls.PKCS1WithSHA256,
			ftls.PSSWithSHA384, ftls.ECDSAWithP384AndSHA384, ftls.PKCS1WithSHA384,
			ftls.PSSWithSHA512, ftls.ECDSAWithP521AndSHA512, ftls.PKCS1WithSHA512,
			ftls.PKCS1WithSHA1, ftls.ECDSAWithSHA1,
		}
	}

	helloBytes, err := msg.MarshalMsg(false)
	if err != nil {
		return nil, err
	}

	return tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, helloBytes)
}
