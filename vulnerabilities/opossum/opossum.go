package opossum

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

const probeTimeout = 5 * time.Second

// dialContextFunc is package-level for deterministic tests.
var dialContextFunc = (&net.Dialer{}).DialContext

// Opossum checks for risky HTTP TLS-upgrade behavior associated with
// CVE-2025-49812 (Apache mod_ssl TLS upgrade attack surface).
type Opossum struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when the endpoint accepts an HTTP Upgrade to TLS.
func (o *Opossum) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()

	target := net.JoinHostPort(host, port)
	conn, err := dialContextFunc(ctx, "tcp", target)
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	defer conn.Close()

	err = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	req := buildUpgradeRequest(host)
	_, err = conn.Write([]byte(req))
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	statusCode, headers, err := readHTTPResponse(conn)
	if err != nil {
		o.Vulnerable = testFailed

		return err
	}

	if acceptsTLSUpgrade(statusCode, headers) {
		o.Vulnerable = vulnerable
	} else {
		o.Vulnerable = notVulnerable
	}

	return nil
}

func buildUpgradeRequest(host string) string {
	return "GET / HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: TLS/1.0\r\n" +
		"\r\n"
}

func readHTTPResponse(conn net.Conn) (int, textproto.MIMEHeader, error) {
	reader := bufio.NewReader(conn)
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

	return strings.Contains(connection, "upgrade") &&
		(strings.Contains(upgrade, "tls/1.0") ||
			strings.Contains(upgrade, "tls/1.1") ||
			strings.Contains(upgrade, "tls/1.2") ||
			strings.Contains(upgrade, "tls/1.3") ||
			strings.Contains(upgrade, "tls"))
}
