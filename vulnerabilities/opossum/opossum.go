package opossum

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/jsandas/tls-vuln-checker/v2/internal/dhetls"
	"github.com/jsandas/tls-vuln-checker/v2/internal/tlsutil"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/result"
	"github.com/jsandas/tls-vuln-checker/v2/vulnerabilities/tlsprofile"
)

const (
	defaultCheckTimeout = 10 * time.Second
	perAttemptTimeout   = 2 * time.Second
	postTLSReadTimeout  = 500 * time.Millisecond
)

const (
	// ProtocolHTTP indicates HTTP Upgrade: TLS/* probing was performed.
	ProtocolHTTP = "http"
	// ProtocolSMTP indicates SMTP STARTTLS desynchronization probing was performed.
	ProtocolSMTP = "smtp"
	// ProtocolIMAP indicates IMAP STARTTLS desynchronization probing was performed.
	ProtocolIMAP = "imap"
	// ProtocolPOP3 indicates POP3 STLS desynchronization probing was performed.
	ProtocolPOP3 = "pop3"
	// ProtocolFTP indicates FTP AUTH TLS desynchronization probing was performed.
	ProtocolFTP = "ftp"
	// ProtocolImplicitTLS indicates the endpoint speaks implicit TLS only.
	ProtocolImplicitTLS = "implicit_tls"

	// SignalNone indicates no Opossum signal was detected.
	SignalNone = "none"
	// SignalImplicitTLSOnly indicates the endpoint rejected plaintext upgrade because it uses implicit TLS.
	SignalImplicitTLSOnly = "implicit_tls_only"
	// SignalHTTPTLSUpgrade indicates the endpoint accepted HTTP Upgrade: TLS/* and completed a TLS handshake.
	SignalHTTPTLSUpgrade = "http_tls_upgrade"
	// SignalSTARTTLSCommandInjection indicates a pipelined command executed inside the upgraded TLS session.
	SignalSTARTTLSCommandInjection = "starttls_command_injection"
)

var errTLSAlertFallback = errors.New("opossum: tls alert fallback to dhe")

var _ result.ProfileChecker = (*Opossum)(nil)

// Opossum checks for opportunistic TLS upgrade / desynchronization exposure (CVE-2025-49812).
type Opossum struct {
	Vulnerable     string                 `json:"vulnerable"`
	Protocol       string                 `json:"protocol,omitempty"`
	Signal         string                 `json:"signal,omitempty"`
	ProfileBuilder tlsprofile.BuilderFunc `json:"-"`
	DialContext    result.DialFunc        `json:"-"`
	Timeout        time.Duration          `json:"-"`
}

// Status returns the result status string for the check.
func (o *Opossum) Status() string {
	return o.Vulnerable
}

func (o *Opossum) reset() {
	o.Vulnerable = ""
	o.Protocol = ""
	o.Signal = ""
}

func (o *Opossum) checkTimeout() time.Duration {
	if o != nil && o.Timeout > 0 {
		return o.Timeout
	}

	return defaultCheckTimeout
}

func (o *Opossum) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if o != nil && o.DialContext != nil {
		return o.DialContext
	}

	return (&net.Dialer{}).DialContext
}

// Check probes the target for HTTP Upgrade: TLS/* acceptance or STARTTLS command injection.
func (o *Opossum) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), o.checkTimeout())
	defer cancel()

	return o.CheckContext(ctx, host, port)
}

// CheckContext executes the Opossum check using ctx for cancellation and deadlines.
// For plaintext HTTP endpoints (such as port 80), leave ProfileBuilder nil; setting
// ProfileBuilder causes CheckContext to attempt TLS profiling before probing.
func (o *Opossum) CheckContext(ctx context.Context, host, port string) error {
	o.reset()

	if host == "" || port == "" {
		o.Vulnerable = result.Error
		o.Signal = SignalNone

		return errors.New("host and port are required")
	}

	if err := ctx.Err(); err != nil {
		o.Vulnerable = result.Error
		o.Signal = SignalNone

		return err
	}

	if o.ProfileBuilder != nil {
		profile, err := o.ProfileBuilder(ctx, host, port)
		if err != nil {
			o.Vulnerable = result.Error
			o.Signal = SignalNone

			return err
		}

		return o.CheckWithProfile(ctx, profile)
	}

	return o.runProbe(ctx, host, port)
}

// CheckWithProfile validates profile and runs the Opossum probe against profile.Host and profile.Port.
// Note: plaintext HTTP endpoints (such as port 80) cannot produce a TLS profile and should call
// CheckContext directly with ProfileBuilder left nil.
func (o *Opossum) CheckWithProfile(ctx context.Context, profile *tlsprofile.Profile) error {
	o.reset()

	if err := ctx.Err(); err != nil {
		o.Vulnerable = result.Error
		o.Signal = SignalNone

		return err
	}

	if profile == nil || profile.Host == "" || profile.Port == "" {
		o.Vulnerable = result.Error
		o.Signal = SignalNone

		return errors.New("valid TLS profile with host and port is required")
	}

	return o.runProbe(ctx, profile.Host, profile.Port)
}

func (o *Opossum) runProbe(ctx context.Context, host, port string) error {
	switch port {
	case "25", "587":
		return o.checkSMTP(ctx, host, port)
	case "143":
		return o.checkSTARTTLSDesync(ctx, host, port, starttlsSpec{
			protocol:      ProtocolIMAP,
			greetPrefix:   "* ",
			pipelinedCmds: "a001 STARTTLS\r\na002 NOOP\r\n",
			acceptPrefix:  "a001 OK ",
			injectPrefix:  "a002 OK",
		})
	case "110":
		return o.checkSTARTTLSDesync(ctx, host, port, starttlsSpec{
			protocol:      ProtocolPOP3,
			greetPrefix:   "+OK ",
			pipelinedCmds: "STLS\r\nNOOP\r\n",
			acceptPrefix:  "+OK ",
			injectPrefix:  "+OK",
		})
	case "21":
		return o.checkSTARTTLSDesync(ctx, host, port, starttlsSpec{
			protocol:      ProtocolFTP,
			greetPrefix:   "220 ",
			pipelinedCmds: "AUTH TLS\r\nNOOP\r\n",
			acceptPrefix:  "234 ",
			injectPrefix:  "200",
		})
	default:
		return o.checkHTTPUpgrade(ctx, host, port)
	}
}

type starttlsSpec struct {
	protocol      string
	greetPrefix   string
	pipelinedCmds string
	acceptPrefix  string
	injectPrefix  string
}

func (o *Opossum) checkSMTP(ctx context.Context, host, port string) error {
	err := o.checkSMTPWithMode(ctx, host, port, false)
	if errors.Is(err, errTLSAlertFallback) {
		return o.checkSMTPWithMode(ctx, host, port, true)
	}

	return err
}

func (o *Opossum) checkSMTPWithMode(ctx context.Context, host, port string, useDHE bool) error {
	o.Protocol = ProtocolSMTP
	o.Signal = SignalNone

	conn, err := o.dialFunc()(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		o.Vulnerable = result.Error

		return err
	}
	defer conn.Close()

	if err = tlsutil.ApplyDeadline(ctx, conn, perAttemptTimeout); err != nil {
		o.Vulnerable = result.Error

		return err
	}

	reader := bufio.NewReader(conn)
	if err = waitForGreeting(reader, "220 "); err != nil {
		o.Vulnerable = result.Error

		return err
	}

	if _, err = conn.Write([]byte("EHLO tlstools.com\r\n")); err != nil {
		o.Vulnerable = result.Error

		return err
	}

	supportsSTARTTLS, err := readSMTPEHLO(reader)
	if err != nil {
		o.Vulnerable = result.Error

		return err
	}

	if !supportsSTARTTLS {
		o.Vulnerable = result.NotVulnerable

		return nil
	}

	return o.runSTARTTLSPipelineProbe(ctx, conn, reader, host, starttlsSpec{
		protocol:      ProtocolSMTP,
		pipelinedCmds: "STARTTLS\r\nNOOP\r\n",
		acceptPrefix:  "220 ",
		injectPrefix:  "250",
	}, useDHE)
}

func readSMTPEHLO(reader *bufio.Reader) (bool, error) {
	supportsSTARTTLS := false

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return false, err
		}

		trimmed := strings.TrimSpace(line)
		upper := strings.ToUpper(trimmed)
		if !strings.HasPrefix(upper, "250") {
			return false, errors.New("unexpected EHLO response: " + trimmed)
		}

		if strings.Contains(upper, "STARTTLS") {
			supportsSTARTTLS = true
		}

		// Final EHLO line has a space at index 3 ("250 "), continuation lines have '-'.
		if len(trimmed) < 4 || trimmed[3] == ' ' {
			return supportsSTARTTLS, nil
		}
	}
}

func (o *Opossum) checkSTARTTLSDesync(ctx context.Context, host, port string, spec starttlsSpec) error {
	err := o.checkSTARTTLSDesyncWithMode(ctx, host, port, spec, false)
	if errors.Is(err, errTLSAlertFallback) {
		return o.checkSTARTTLSDesyncWithMode(ctx, host, port, spec, true)
	}

	return err
}

func (o *Opossum) checkSTARTTLSDesyncWithMode(ctx context.Context, host, port string, spec starttlsSpec, useDHE bool) error {
	o.Protocol = spec.protocol
	o.Signal = SignalNone

	conn, err := o.dialFunc()(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		o.Vulnerable = result.Error

		return err
	}
	defer conn.Close()

	if err = tlsutil.ApplyDeadline(ctx, conn, perAttemptTimeout); err != nil {
		o.Vulnerable = result.Error

		return err
	}

	reader := bufio.NewReader(conn)
	if err = waitForGreeting(reader, spec.greetPrefix); err != nil {
		o.Vulnerable = result.Error

		return err
	}

	return o.runSTARTTLSPipelineProbe(ctx, conn, reader, host, spec, useDHE)
}

func (o *Opossum) runSTARTTLSPipelineProbe(
	ctx context.Context,
	conn net.Conn,
	reader *bufio.Reader,
	host string,
	spec starttlsSpec,
	useDHE bool,
) error {
	if _, err := conn.Write([]byte(spec.pipelinedCmds)); err != nil {
		o.Vulnerable = result.Error

		return err
	}

	line, err := reader.ReadString('\n')
	if err != nil {
		if tlsutil.IsConnectionClosed(err) {
			o.Vulnerable = result.NotVulnerable

			return nil
		}

		o.Vulnerable = result.Error

		return err
	}

	if !strings.HasPrefix(line, spec.acceptPrefix) {
		o.Vulnerable = result.NotVulnerable

		return nil
	}

	var tlsReader *bufio.Reader
	if useDHE {
		hsCtx, cancel := context.WithTimeout(ctx, perAttemptTimeout)
		defer cancel()

		dheConn := dhetls.Client(&prefixedConn{Conn: conn, reader: reader}, dhetls.Config{
			MinVersion:           tls.VersionTLS10,
			MaxVersion:           tls.VersionTLS12,
			ServerName:           tlsutil.ServerNameFromHost(host),
			CipherSuites:         dhetls.AllCipherSuites(),
			ExtendedMasterSecret: true,
		})
		if err = dheConn.HandshakeContext(hsCtx); err != nil {
			o.Vulnerable = result.NotVulnerable

			return nil
		}
		if err = tlsutil.ApplyDeadline(ctx, conn, postTLSReadTimeout); err != nil {
			o.Vulnerable = result.NotVulnerable

			return nil
		}
		tlsReader = bufio.NewReader(dheConn)
	} else {
		tlsConn := tls.Client(&prefixedConn{Conn: conn, reader: reader}, &tls.Config{
			//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
			ServerName:         tlsutil.ServerNameFromHost(host),
		})

		if err = tlsConn.HandshakeContext(ctx); err != nil {
			if tlsutil.IsTLSAlert(err) {
				return errTLSAlertFallback
			}
			o.Vulnerable = result.NotVulnerable

			return nil
		}

		if err = tlsutil.ApplyDeadline(ctx, tlsConn, postTLSReadTimeout); err != nil {
			o.Vulnerable = result.NotVulnerable

			return nil
		}

		tlsReader = bufio.NewReader(tlsConn)
	}

	reply, readErr := tlsReader.ReadString('\n')
	if readErr != nil && len(reply) == 0 {
		o.Vulnerable = result.NotVulnerable

		return nil
	}

	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(reply)), strings.ToUpper(spec.injectPrefix)) {
		o.Vulnerable = result.Vulnerable
		o.Signal = SignalSTARTTLSCommandInjection

		return nil
	}

	o.Vulnerable = result.NotVulnerable

	return nil
}

func waitForGreeting(reader *bufio.Reader, prefix string) error {
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return err
		}

		if strings.HasPrefix(line, prefix) {
			return nil
		}
	}
}

func (o *Opossum) checkHTTPUpgrade(ctx context.Context, host, port string) error {
	o.Protocol = ProtocolHTTP
	o.Signal = SignalNone

	for _, tokens := range []string{"TLS/1.3, TLS/1.2, TLS/1.1, TLS/1.0", "TLS/1.0"} {
		done, err := o.checkHTTPUpgradeToken(ctx, host, port, tokens)
		if done || err != nil {
			return err
		}
	}

	o.Vulnerable = result.NotVulnerable

	return nil
}

func (o *Opossum) checkHTTPUpgradeToken(ctx context.Context, host, port, upgradeTokens string) (bool, error) {
	status, headers, upgradedConn, implicitTLS, err := o.tryHTTPUpgrade(ctx, host, port, upgradeTokens)
	if implicitTLS {
		o.Vulnerable = result.NotVulnerable
		o.Protocol = ProtocolImplicitTLS
		o.Signal = SignalImplicitTLSOnly

		return true, nil
	}

	if err != nil {
		o.Vulnerable = result.Error

		return true, err
	}

	if !acceptsTLSUpgrade(status, headers) {
		if upgradedConn != nil {
			_ = upgradedConn.Close()
		}

		return false, nil
	}

	err = o.verifyTLSUpgrade(ctx, host, upgradedConn, false)
	if !errors.Is(err, errTLSAlertFallback) {
		return true, err
	}

	status, headers, upgradedConn, implicitTLS, err = o.tryHTTPUpgrade(ctx, host, port, upgradeTokens)
	if implicitTLS {
		o.Vulnerable = result.NotVulnerable
		o.Protocol = ProtocolImplicitTLS
		o.Signal = SignalImplicitTLSOnly

		return true, nil
	}

	if err != nil {
		o.Vulnerable = result.Error

		return true, err
	}

	if !acceptsTLSUpgrade(status, headers) {
		if upgradedConn != nil {
			_ = upgradedConn.Close()
		}
		o.Vulnerable = result.NotVulnerable

		return true, nil
	}

	return true, o.verifyTLSUpgrade(ctx, host, upgradedConn, true)
}

func (o *Opossum) tryHTTPUpgrade(
	ctx context.Context,
	host, port, upgradeTokens string,
) (int, textproto.MIMEHeader, net.Conn, bool, error) {
	conn, err := o.dialFunc()(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return 0, nil, nil, false, err
	}

	if err = tlsutil.ApplyDeadline(ctx, conn, perAttemptTimeout); err != nil {
		_ = conn.Close()

		return 0, nil, nil, false, err
	}

	req := buildUpgradeRequest(host, port, upgradeTokens)
	if _, err = conn.Write([]byte(req)); err != nil {
		_ = conn.Close()

		return 0, nil, nil, false, err
	}

	reader := bufio.NewReader(conn)
	peek, peekErr := reader.Peek(2)
	if peekErr == nil && peek[0] == 0x15 && peek[1] == 0x03 {
		_ = conn.Close()

		return 0, nil, nil, true, nil
	}

	if peekErr != nil && len(peek) == 0 && tlsutil.IsConnectionClosed(peekErr) {
		_ = conn.Close()
		if o.isImplicitTLSEndpoint(ctx, host, port) {
			return 0, nil, nil, true, nil
		}

		return 0, nil, nil, false, peekErr
	}

	statusCode, headers, err := readHTTPResponse(reader)
	if err != nil {
		_ = conn.Close()
		if tlsutil.IsConnectionClosed(err) && o.isImplicitTLSEndpoint(ctx, host, port) {
			return 0, nil, nil, true, nil
		}

		return 0, nil, nil, false, err
	}

	return statusCode, headers, &prefixedConn{Conn: conn, reader: reader}, false, nil
}

func (o *Opossum) verifyTLSUpgrade(ctx context.Context, host string, conn net.Conn, useDHE bool) error {
	defer conn.Close()

	if useDHE {
		hsCtx, cancel := context.WithTimeout(ctx, perAttemptTimeout)
		defer cancel()

		dheConn := dhetls.Client(conn, dhetls.Config{
			MinVersion:           tls.VersionTLS10,
			MaxVersion:           tls.VersionTLS12,
			ServerName:           tlsutil.ServerNameFromHost(host),
			CipherSuites:         dhetls.AllCipherSuites(),
			ExtendedMasterSecret: true,
		})
		if err := dheConn.HandshakeContext(hsCtx); err != nil {
			o.Vulnerable = result.NotVulnerable
			o.Signal = SignalNone

			return nil
		}

		o.Vulnerable = result.Vulnerable
		o.Signal = SignalHTTPTLSUpgrade

		return nil
	}

	tlsConn := tls.Client(conn, &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         tlsutil.ServerNameFromHost(host),
	})

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if tlsutil.IsTLSAlert(err) {
			return errTLSAlertFallback
		}
		o.Vulnerable = result.NotVulnerable
		o.Signal = SignalNone

		return nil
	}

	o.Vulnerable = result.Vulnerable
	o.Signal = SignalHTTPTLSUpgrade

	return nil
}

func (o *Opossum) isImplicitTLSEndpoint(ctx context.Context, host, port string) bool {
	goCtx, goCancel := context.WithTimeout(ctx, perAttemptTimeout)
	conn, err := o.dialFunc()(goCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		goCancel()

		return false
	}

	tlsConn := tls.Client(conn, &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         tlsutil.ServerNameFromHost(host),
	})
	err = tlsConn.HandshakeContext(goCtx)
	_ = tlsConn.Close()
	goCancel()
	if err == nil {
		return true
	}

	if !tlsutil.IsTLSAlert(err) {
		return false
	}

	dheCtx, dheCancel := context.WithTimeout(ctx, perAttemptTimeout)
	defer dheCancel()

	dheRaw, err := o.dialFunc()(dheCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}

	dheConn := dhetls.Client(dheRaw, dhetls.Config{
		MinVersion:           tls.VersionTLS10,
		MaxVersion:           tls.VersionTLS12,
		ServerName:           tlsutil.ServerNameFromHost(host),
		CipherSuites:         dhetls.AllCipherSuites(),
		ExtendedMasterSecret: true,
	})
	defer dheConn.Close()

	return dheConn.HandshakeContext(dheCtx) == nil
}

func buildUpgradeRequest(host, port, upgradeTokens string) string {
	return "GET / HTTP/1.1\r\n" +
		"Host: " + formatHostHeader(host, port) + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: " + upgradeTokens + "\r\n" +
		"\r\n"
}

func formatHostHeader(host, port string) string {
	ip := net.ParseIP(host)
	isIPv6 := ip != nil && ip.To4() == nil

	if port == "80" {
		if isIPv6 {
			return "[" + host + "]"
		}

		return host
	}

	return net.JoinHostPort(host, port)
}

func readHTTPResponse(reader *bufio.Reader) (int, textproto.MIMEHeader, error) {
	tp := textproto.NewReader(reader)

	statusLine, err := tp.ReadLine()
	if err != nil {
		return 0, nil, err
	}

	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 {
		return 0, nil, errors.New("invalid http status line")
	}

	statusCode, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, err
	}

	headers, err := tp.ReadMIMEHeader()
	if err != nil {
		return 0, nil, err
	}

	return statusCode, headers, nil
}

func acceptsTLSUpgrade(statusCode int, headers textproto.MIMEHeader) bool {
	if statusCode != 101 {
		return false
	}

	connection := strings.ToLower(headers.Get("Connection"))
	upgrade := strings.ToLower(headers.Get("Upgrade"))

	return strings.Contains(connection, "upgrade") && strings.Contains(upgrade, "tls")
}

type prefixedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}
