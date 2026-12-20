package heartbleed

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jsandas/starttls-go/starttls"

	"github.com/jsandas/tls-vuln-checker/internal/result"
	"github.com/jsandas/tls-vuln-checker/internal/tlsutil"
)

const (
	defaultCheckTimeout = 3 * time.Second
	defaultWriteTimeout = 2 * time.Second
)

// write sends data to conn with a write deadline bounded by ctx and timeout.
func write(ctx context.Context, conn net.Conn, data []byte, timeout time.Duration) error {
	if err := tlsutil.ApplyWriteDeadline(conn, ctx, timeout); err != nil {
		return err
	}

	_, err := conn.Write(data)

	return err
}

// Heartbleed checks for the OpenSSL Heartbleed vulnerability (CVE-2014-0160).
type Heartbleed struct {
	Vulnerable       string                                                               `json:"vulnerable"`
	ExtensionEnabled bool                                                                 `json:"extension"`
	DialContext      func(ctx context.Context, network, address string) (net.Conn, error) `json:"-"`
	StartTLS         func(ctx context.Context, conn net.Conn, port string) error          `json:"-"`
}

func (h *Heartbleed) dialFunc() func(context.Context, string, string) (net.Conn, error) {
	if h != nil && h.DialContext != nil {
		return h.DialContext
	}

	return (&net.Dialer{}).DialContext
}

func (h *Heartbleed) startTLSFunc() func(context.Context, net.Conn, string) error {
	if h != nil && h.StartTLS != nil {
		return h.StartTLS
	}

	return starttls.StartTLS
}

// Check tests for Heartbleed using a default timeout.
func (h *Heartbleed) Check(host string, port string, tlsVers int) error {
	ctx, cancel := context.WithTimeout(context.Background(), defaultCheckTimeout)
	defer cancel()

	return h.CheckContext(ctx, host, port, tlsVers)
}

// CheckContext tests for Heartbleed using ctx for cancellation and deadlines.
func (h *Heartbleed) CheckContext(ctx context.Context, host string, port string, tlsVers int) error {
	conn, err := h.dialFunc()(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		h.Vulnerable = result.Error

		return err
	}
	defer conn.Close()

	/*
		only test up to tlsv1.2 because not possible
		with tlsv1.3
	*/
	if tlsVers > tls.VersionTLS12 {
		tlsVers = tls.VersionTLS12
	}

	if err = tlsutil.ApplyContextDeadline(conn, ctx); err != nil {
		h.Vulnerable = result.Error

		return err
	}

	err = h.startTLSFunc()(ctx, conn, port)
	if err != nil {
		h.Vulnerable = result.Error

		return err
	}

	// Send clientHello
	clientHello := makeClientHello(host, tlsVers)

	err = write(ctx, conn, clientHello, defaultWriteTimeout)
	if err != nil {
		h.Vulnerable = result.Error

		return err
	}

	connbuf := bufio.NewReader(conn)

	hBEnabled, err := checkExtension(connbuf)
	if err != nil {
		if !tlsutil.IsConnectionClosed(err) {
			h.Vulnerable = result.Error

			return err
		}
	}

	if hBEnabled {
		h.ExtensionEnabled = true

		payload := makePayload(tlsVers)

		err = write(ctx, conn, payload, defaultWriteTimeout)
		if err != nil {
			h.Vulnerable = result.Error

			return err
		}

		h.Vulnerable = heartbeatListen(ctx, conn, connbuf)

		return nil
	}

	h.Vulnerable = result.NotApplicable

	return nil
}

// checks if handshake was successful and if the
// heartbeat extension is enabled.
func checkExtension(buff *bufio.Reader) (bool, error) {
	var data []byte

	var err error

	hBEnabled := false

	for {
		b, err := buff.ReadByte()
		if err != nil {
			return hBEnabled, err
		}

		data = append(data, b)

		// is heartbeat extension enabled?
		if strings.HasSuffix(fmt.Sprintf("%X", data), "000F000101") {
			hBEnabled = true
		}

		// is serverHello finished
		if strings.HasSuffix(fmt.Sprintf("%X", data), "0E000000") {
			break
		}
	}

	return hBEnabled, err
}

// Reads from buffer and checks the size of the response
// to determine if heartbleed was exploited.
func heartbeatListen(ctx context.Context, conn net.Conn, buff *bufio.Reader) string {
	_ = tlsutil.ApplyReadDeadline(conn, ctx, time.Second)

	// Create a channel to signal when to stop reading
	done := make(chan struct{})
	defer close(done)

	// Create a channel for collecting data
	dataChan := make(chan []byte, 1)

	// Start reader goroutine with proper error handling
	go func() {
		var data []byte

		defer func() {
			dataChan <- data // Send collected data before exiting
		}()

		timeout := time.After(1 * time.Second)
		i := 0

		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-timeout:
				if len(data) == 0 {
					return // No data received within timeout
				}
			default:
				if i > 3 && buff.Buffered() == 0 {
					return // No more data to read
				}

				b, err := buff.ReadByte()
				if err != nil {
					return
				}

				data = append(data, b)
				if len(data) >= 1600 {
					return // Found vulnerability
				}

				if buff.Buffered() == 0 {
					i++
					// Small sleep to prevent tight loop
					time.Sleep(100 * time.Millisecond)
				}
			}
		}
	}()

	// Wait for the reader goroutine to finish and collect data
	data := <-dataChan

	if len(data) >= 1600 {
		return result.Vulnerable
	}

	return result.NotVulnerable
}
