package opossum

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"

	defaultCheckTimeout = 10 * time.Second
	postTLSReadTimeout  = 500 * time.Millisecond
)

const (
	protocolHTTP        = "http"
	protocolSMTP        = "smtp"
	protocolIMAP        = "imap"
	protocolPOP3        = "pop3"
	protocolFTP         = "ftp"
	protocolImplicitTLS = "implicit_tls"

	signalNone                     = "none"
	signalImplicitTLSOnly          = "implicit_tls_only"
	signalHTTPTLSUpgrade           = "http_tls_upgrade"
	signalSTARTTLSCommandInjection = "starttls_command_injection"
)

// dialContextFunc is package-level for deterministic tests.
var dialContextFunc = (&net.Dialer{}).DialContext

// Opossum checks for opportunistic TLS upgrade / desynchronization exposure (CVE-2025-49812).
type Opossum struct {
	Vulnerable string `json:"vulnerable"`
	Protocol   string `json:"protocol,omitempty"`
	Signal     string `json:"signal,omitempty"`
}

// Check probes the target for HTTP Upgrade: TLS/* acceptance or STARTTLS command injection.
func (o *Opossum) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return o.CheckContext(ctx, host, port)
}

// CheckContext executes the Opossum check using ctx for cancellation and deadlines.
func (o *Opossum) CheckContext(ctx context.Context, host, port string) error {
	switch port {
	case "25", "587":
		return o.checkSMTP(ctx, host, port)
	case "143":
		return o.checkSTARTTLSDesync(ctx, host, port, starttlsSpec{
			protocol:      protocolIMAP,
			greetPrefix:   "* ",
			pipelinedCmds: "a001 STARTTLS\r\na002 NOOP\r\n",
			acceptPrefix:  "a001 OK ",
			injectPrefix:  "a002 OK",
		})
	case "110":
		return o.checkSTARTTLSDesync(ctx, host, port, starttlsSpec{
			protocol:      protocolPOP3,
			greetPrefix:   "+OK ",
			pipelinedCmds: "STLS\r\nNOOP\r\n",
			acceptPrefix:  "+OK ",
			injectPrefix:  "+OK",
		})
	case "21":
		return o.checkSTARTTLSDesync(ctx, host, port, starttlsSpec{
			protocol:      protocolFTP,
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
	o.Protocol = protocolSMTP
	o.Signal = signalNone

	conn, err := dialContextFunc(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}
	defer conn.Close()

	if err = applyDeadline(conn, ctx, 2*time.Second); err != nil {
		o.Vulnerable = testFailed

		return err
	}

	reader := bufio.NewReader(conn)
	if err = waitForGreeting(reader, "220 "); err != nil {
		o.Vulnerable = testFailed

		return err
	}

	if _, err = conn.Write([]byte("EHLO tlstools.com\r\n")); err != nil {
		o.Vulnerable = testFailed

		return err
	}

	supportsSTARTTLS, err := readSMTPEHLO(reader)
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	if !supportsSTARTTLS {
		o.Vulnerable = notVulnerable

		return nil
	}

	return o.runSTARTTLSPipelineProbe(ctx, conn, reader, host, starttlsSpec{
		protocol:      protocolSMTP,
		pipelinedCmds: "STARTTLS\r\nNOOP\r\n",
		acceptPrefix:  "220 ",
		injectPrefix:  "250",
	})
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
	o.Protocol = spec.protocol
	o.Signal = signalNone

	conn, err := dialContextFunc(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}
	defer conn.Close()

	if err = applyDeadline(conn, ctx, 2*time.Second); err != nil {
		o.Vulnerable = testFailed

		return err
	}

	reader := bufio.NewReader(conn)
	if err = waitForGreeting(reader, spec.greetPrefix); err != nil {
		o.Vulnerable = testFailed

		return err
	}

	return o.runSTARTTLSPipelineProbe(ctx, conn, reader, host, spec)
}

func (o *Opossum) runSTARTTLSPipelineProbe(
	ctx context.Context,
	conn net.Conn,
	reader *bufio.Reader,
	host string,
	spec starttlsSpec,
) error {
	if _, err := conn.Write([]byte(spec.pipelinedCmds)); err != nil {
		o.Vulnerable = testFailed

		return err
	}

	line, err := reader.ReadString('\n')
	if err != nil {
		if isClosedConnection(err) {
			o.Vulnerable = notVulnerable

			return nil
		}

		o.Vulnerable = testFailed

		return err
	}

	if !strings.HasPrefix(line, spec.acceptPrefix) {
		o.Vulnerable = notVulnerable

		return nil
	}

	tlsConn := tls.Client(&prefixedConn{Conn: conn, reader: reader}, &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         serverNameFromHost(host),
	})

	if err = tlsConn.HandshakeContext(ctx); err != nil {
		o.Vulnerable = notVulnerable

		return nil
	}

	if err = applyDeadline(tlsConn, ctx, postTLSReadTimeout); err != nil {
		o.Vulnerable = notVulnerable

		return nil
	}

	tlsReader := bufio.NewReader(tlsConn)
	reply, readErr := tlsReader.ReadString('\n')
	if readErr != nil && len(reply) == 0 {
		o.Vulnerable = notVulnerable

		return nil
	}

	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(reply)), strings.ToUpper(spec.injectPrefix)) {
		o.Vulnerable = vulnerable
		o.Signal = signalSTARTTLSCommandInjection

		return nil
	}

	o.Vulnerable = notVulnerable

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
	o.Protocol = protocolHTTP
	o.Signal = signalNone

	status, headers, upgradedConn, implicitTLS, err := o.tryHTTPUpgrade(ctx, host, port, "TLS/1.3, TLS/1.2, TLS/1.1, TLS/1.0")
	if implicitTLS {
		o.Vulnerable = notVulnerable
		o.Protocol = protocolImplicitTLS
		o.Signal = signalImplicitTLSOnly

		return nil
	}

	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	if acceptsTLSUpgrade(status, headers) {
		return o.verifyTLSUpgrade(ctx, host, upgradedConn)
	}
	if upgradedConn != nil {
		_ = upgradedConn.Close()
	}

	// Retry once with single legacy TLS/1.0 token for older RFC 2817 servers.
	status, headers, upgradedConn, implicitTLS, err = o.tryHTTPUpgrade(ctx, host, port, "TLS/1.0")
	if implicitTLS {
		o.Vulnerable = notVulnerable
		o.Protocol = protocolImplicitTLS
		o.Signal = signalImplicitTLSOnly

		return nil
	}

	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	if acceptsTLSUpgrade(status, headers) {
		return o.verifyTLSUpgrade(ctx, host, upgradedConn)
	}
	if upgradedConn != nil {
		_ = upgradedConn.Close()
	}

	o.Vulnerable = notVulnerable

	return nil
}

func (o *Opossum) tryHTTPUpgrade(
	ctx context.Context,
	host, port, upgradeTokens string,
) (int, textproto.MIMEHeader, net.Conn, bool, error) {
	conn, err := dialContextFunc(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return 0, nil, nil, false, err
	}

	if err = applyDeadline(conn, ctx, 2*time.Second); err != nil {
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

	if peekErr != nil && len(peek) == 0 && isClosedConnection(peekErr) {
		_ = conn.Close()
		if o.isImplicitTLSEndpoint(ctx, host, port) {
			return 0, nil, nil, true, nil
		}

		return 0, nil, nil, false, peekErr
	}

	statusCode, headers, err := readHTTPResponse(reader)
	if err != nil {
		_ = conn.Close()
		if isClosedConnection(err) && o.isImplicitTLSEndpoint(ctx, host, port) {
			return 0, nil, nil, true, nil
		}

		return 0, nil, nil, false, err
	}

	return statusCode, headers, &prefixedConn{Conn: conn, reader: reader}, false, nil
}

func (o *Opossum) verifyTLSUpgrade(ctx context.Context, host string, conn net.Conn) error {
	defer conn.Close()

	tlsConn := tls.Client(conn, &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         serverNameFromHost(host),
	})

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		o.Vulnerable = notVulnerable
		o.Signal = signalNone

		return nil
	}

	o.Vulnerable = vulnerable
	o.Signal = signalHTTPTLSUpgrade

	return nil
}

func (o *Opossum) isImplicitTLSEndpoint(ctx context.Context, host, port string) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	conn, err := dialContextFunc(probeCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}

	tlsConn := tls.Client(conn, &tls.Config{
		//gosec:disable G402 -- InsecureSkipVerify is intentionally used by this TLS vulnerability scanner.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
		ServerName:         serverNameFromHost(host),
	})
	defer tlsConn.Close()

	return tlsConn.HandshakeContext(probeCtx) == nil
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

func applyDeadline(conn net.Conn, ctx context.Context, fallback time.Duration) error {
	deadline := time.Now().Add(fallback)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	return conn.SetDeadline(deadline)
}

func isClosedConnection(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

func serverNameFromHost(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return ""
	}

	return host
}
