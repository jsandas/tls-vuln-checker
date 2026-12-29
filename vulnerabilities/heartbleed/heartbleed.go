package heartbleed

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/jsandas/tls-simulator/ftls"

	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	defaultCheckTimeout   = 15 * time.Second
	defaultWriteTimeout   = 2 * time.Second
	defaultReadTimeout    = 2 * time.Second
	heartbeatPayloadLen   = uint16(0x4000) // 16384 bytes
	maxNonHeartbeatRecord = 32
)

var candidateVersions = []uint16{
	ftls.VersionTLS12,
	ftls.VersionTLS11,
	ftls.VersionTLS10,
}

var tls12ModernSuites = []uint16{
	ftls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	ftls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	ftls.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	ftls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	ftls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA256,
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA256,
}

var legacyCipherSuites = []uint16{
	ftls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_AES_256_CBC_SHA,
	ftls.TLS_RSA_WITH_AES_256_CBC_SHA,
	ftls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_AES_128_CBC_SHA,
	ftls.TLS_RSA_WITH_AES_128_CBC_SHA,
	ftls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	ftls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
	ftls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
	ftls.TLS_RSA_WITH_RC4_128_SHA,
	ftls.TLS_RSA_WITH_RC4_128_MD5,
}

var _ result.ProfileChecker = (*Heartbleed)(nil)

// Heartbleed checks for the OpenSSL Heartbleed vulnerability (CVE-2014-0160).
type Heartbleed struct {
	Vulnerable       string                 `json:"vulnerable"`
	ExtensionEnabled bool                   `json:"extensionEnabled"`
	ProfileBuilder   tlsprofile.BuilderFunc `json:"-"`
	DialContext      result.DialFunc        `json:"-"`
	StartTLS         result.StartTLSFunc    `json:"-"`
	Timeout          time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (h *Heartbleed) Status() string {
	return h.Vulnerable
}

func (h *Heartbleed) reset() {
	h.Vulnerable = ""
	h.ExtensionEnabled = false
}

func (h *Heartbleed) checkTimeout() time.Duration {
	if h != nil && h.Timeout > 0 {
		return h.Timeout
	}

	return defaultCheckTimeout
}

func (h *Heartbleed) profileBuilderFunc() tlsprofile.BuilderFunc {
	if h != nil && h.ProfileBuilder != nil {
		return h.ProfileBuilder
	}

	if h != nil && (h.DialContext != nil || h.StartTLS != nil || h.Timeout > 0) {
		p := &tlsprofile.Profiler{
			DialContext: h.DialContext,
			StartTLS:    h.StartTLS,
			Timeout:     h.Timeout,
		}

		return p.Build
	}

	return tlsprofile.Build
}

// Check tests for Heartbleed using a default timeout.
func (h *Heartbleed) Check(host string, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), h.checkTimeout())
	defer cancel()

	return h.CheckContext(ctx, host, port)
}

// CheckContext tests for Heartbleed using ctx for cancellation and deadlines.
func (h *Heartbleed) CheckContext(ctx context.Context, host string, port string) error {
	h.reset()

	if host == "" || port == "" {
		h.Vulnerable = result.Error

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		h.Vulnerable = result.Error

		return err
	}

	profile, err := h.profileBuilderFunc()(ctx, host, port)
	if err != nil {
		h.Vulnerable = result.Error

		return err
	}

	return h.CheckWithProfile(ctx, profile)
}

// CheckWithProfile evaluates profile and probes TLS 1.2 → 1.1 → 1.0 for Heartbleed.
func (h *Heartbleed) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	h.reset()

	if err := ctx.Err(); err != nil {
		h.Vulnerable = result.Error

		return err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		h.Vulnerable = result.Error

		return errors.New("valid TLS profile with host and port is required")
	}

	var versions []uint16
	for _, ver := range candidateVersions {
		if profile.SupportsVersion(ver) {
			versions = append(versions, ver)
		}
	}

	if len(versions) == 0 {
		h.Vulnerable = result.NotVulnerable

		return nil
	}

	for _, ver := range versions {
		suites := mergeCipherSuites(profile.CipherSuitesForVersion(ver), defaultCipherSuitesForVersion(ver))
		hbEnabled, status, serverHelloSeen, err := h.probeVersion(ctx, profile.Host, profile.Port, ver, suites)
		if err != nil {
			h.ExtensionEnabled = hbEnabled
			h.Vulnerable = result.Error

			return err
		}

		if serverHelloSeen {
			h.ExtensionEnabled = hbEnabled
			h.Vulnerable = status

			return nil
		}
	}

	h.Vulnerable = result.NotVulnerable

	return nil
}

// CheckVersionContext probes a specific TLS version (TLS 1.0–1.2) for Heartbleed.
func (h *Heartbleed) CheckVersionContext(ctx context.Context, host, port string, version uint16) error {
	h.reset()

	if version < ftls.VersionTLS10 || version > ftls.VersionTLS12 {
		h.Vulnerable = result.NotVulnerable

		return nil
	}

	hbEnabled, status, _, err := h.probeVersion(ctx, host, port, version, defaultCipherSuitesForVersion(version))
	h.ExtensionEnabled = hbEnabled
	h.Vulnerable = status

	return err
}

func defaultCipherSuitesForVersion(version uint16) []uint16 {
	if version == ftls.VersionTLS12 {
		out := make([]uint16, 0, len(tls12ModernSuites)+len(legacyCipherSuites))
		out = append(out, tls12ModernSuites...)
		out = append(out, legacyCipherSuites...)

		return out
	}

	return append([]uint16(nil), legacyCipherSuites...)
}

func mergeCipherSuites(primary, fallback []uint16) []uint16 {
	seen := make(map[uint16]struct{}, len(primary)+len(fallback))
	out := make([]uint16, 0, len(primary)+len(fallback))

	for _, s := range primary {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	for _, s := range fallback {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	return out
}

func (h *Heartbleed) probeVersion(
	ctx context.Context,
	host, port string,
	version uint16,
	suites []uint16,
) (bool, string, bool, error) {
	conn, err := tlsutil.DialAndStartTLS(ctx, h.DialContext, h.StartTLS, host, port)
	if err != nil {
		return false, result.Error, false, err
	}
	defer conn.Close()

	clientHello, err := buildClientHello(host, version, suites)
	if err != nil {
		return false, result.Error, false, err
	}

	if err = tlsutil.ApplyWriteDeadline(ctx, conn, defaultWriteTimeout); err != nil {
		return false, result.Error, false, err
	}

	if _, err = conn.Write(clientHello); err != nil {
		return false, result.Error, false, err
	}

	hr := tlsutil.NewHandshakeReader(conn)
	negotiatedVersion := version
	serverHelloSeen := false
	hbEnabled := false

	for {
		msg, readErr := hr.Next()
		if readErr != nil {
			var alertErr *tlsutil.AlertError
			if errors.As(readErr, &alertErr) {
				return hbEnabled, result.NotVulnerable, serverHelloSeen, nil
			}

			if tlsutil.IsConnectionClosed(readErr) {
				return hbEnabled, result.NotVulnerable, serverHelloSeen, nil
			}

			return false, result.Error, serverHelloSeen, readErr
		}

		if msg.Type == ftls.TypeServerHello {
			serverHelloSeen = true

			sh := &ftls.ServerHelloMsg{}
			if sh.Unmarshal(msg.Raw) && sh.Vers != 0 {
				negotiatedVersion = sh.Vers
			}

			mode, present, parseErr := tlsutil.ParseServerHelloHeartbeatMode(msg.Raw)
			if parseErr != nil {
				return false, result.Error, serverHelloSeen, fmt.Errorf("parse ServerHello heartbeat extension: %w", parseErr)
			}

			if present && (mode == tlsutil.HeartbeatModePeerAllowedToSend || mode == tlsutil.HeartbeatModePeerNotAllowedToSend) {
				hbEnabled = true
			}
		} else if msg.Type == ftls.TypeServerHelloDone {
			break
		}
	}

	if !hbEnabled {
		return false, result.NotVulnerable, serverHelloSeen, nil
	}

	hbPayload := []byte{
		tlsutil.HeartbeatMessageRequest,
		byte(heartbeatPayloadLen >> 8),
		byte(heartbeatPayloadLen & 0xff),
	}

	hbRecord, err := tlsutil.BuildTLSRecord(tlsutil.RecordTypeHeartbeat, negotiatedVersion, hbPayload)
	if err != nil {
		return true, result.Error, serverHelloSeen, err
	}

	if err = tlsutil.ApplyWriteDeadline(ctx, conn, defaultWriteTimeout); err != nil {
		return true, result.Error, serverHelloSeen, err
	}

	if _, err = conn.Write(hbRecord); err != nil {
		if tlsutil.IsConnectionClosed(err) {
			return true, result.NotVulnerable, serverHelloSeen, nil
		}

		return true, result.Error, serverHelloSeen, err
	}

	status, err := readHeartbeatResponse(ctx, conn)
	if err != nil {
		return true, status, serverHelloSeen, err
	}

	return true, status, serverHelloSeen, nil
}

func readHeartbeatResponse(ctx context.Context, conn net.Conn) (string, error) {
	seenResp := false
	declaredLen := 0
	accumulated := 0
	skipped := 0

	for {
		if err := tlsutil.ApplyReadDeadline(ctx, conn, defaultReadTimeout); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result.Error, ctxErr
			}

			return result.NotVulnerable, nil
		}

		recType, _, body, err := tlsutil.ReadTLSRecord(conn)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return result.Error, ctxErr
			}

			return result.NotVulnerable, nil
		}

		switch recType {
		case tlsutil.RecordTypeAlert:
			return result.NotVulnerable, nil
		case tlsutil.RecordTypeHeartbeat:
			if !seenResp {
				if len(body) < 3 || body[0] != tlsutil.HeartbeatMessageResponse {
					return result.NotVulnerable, nil
				}

				declaredLen = int(binary.BigEndian.Uint16(body[1:3]))
				accumulated = len(body) - 3
				seenResp = true

				if declaredLen == 0 {
					return result.NotVulnerable, nil
				}
			} else {
				accumulated += len(body)
			}

			if declaredLen > 0 && accumulated > 0 {
				return result.Vulnerable, nil
			}
		default:
			skipped++
			if skipped >= maxNonHeartbeatRecord {
				return result.NotVulnerable, nil
			}
		}
	}
}

func buildClientHello(host string, version uint16, suites []uint16) ([]byte, error) {
	if len(suites) == 0 {
		suites = defaultCipherSuitesForVersion(version)
	}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	msg := &ftls.ClientHelloMsg{
		Vers:                         version,
		Random:                       random,
		SessionId:                    []byte{},
		CipherSuites:                 suites,
		CompressionMethods:           []uint8{ftls.CompressionNone},
		ServerName:                   tlsutil.ServerNameFromHost(host),
		SecureRenegotiationSupported: true,
		TicketSupported:              true,
		SupportedPoints:              []uint8{ftls.PointFormatUncompressed},
		SupportedCurves:              []ftls.CurveID{ftls.X25519, ftls.CurveP256, ftls.CurveP384, ftls.CurveP521},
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

	withHB, err := tlsutil.AppendHeartbeatExtension(helloBytes, tlsutil.HeartbeatModePeerAllowedToSend)
	if err != nil {
		return nil, err
	}

	return tlsutil.BuildTLSRecord(tlsutil.RecordTypeHandshake, version, withHB)
}
