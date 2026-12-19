package ticketbleed

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jsandas/tls-simulator/simulator"
)

const (
	notVulnerable = "no"
	vulnerable    = "yes"
	testFailed    = "error"
)

const sessionTicketExtension uint16 = 0x0023

// performHandshakeFunc is package-level for deterministic tests.
var performHandshakeFunc = simulator.PerformTLSHandshake

// Ticketbleed checks for non-empty SessionTicket extension data in ServerHello.
type Ticketbleed struct {
	Vulnerable string `json:"vulnerable"`
}

// Check reports vulnerable when the ServerHello session_ticket extension
// contains non-zero extension data bytes.
func (t *Ticketbleed) Check(host, port string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	select {
	case <-ctx.Done():
		t.Vulnerable = testFailed

		return ctx.Err()
	default:
	}

	addr := host + ":" + port
	result, err := performHandshakeFunc(0x0303, nil, nil, addr)
	if err != nil {
		t.Vulnerable = testFailed

		return err
	}

	if result == nil || result.ServerHello == nil {
		t.Vulnerable = testFailed

		return errors.New("missing serverhello")
	}

	length, present, parseErr := sessionTicketExtensionLength(result.ServerHello.Original)
	if parseErr != nil {
		t.Vulnerable = testFailed

		return parseErr
	}

	if !present {
		t.Vulnerable = notVulnerable

		return nil
	}

	if length > 0 {
		t.Vulnerable = vulnerable

		return nil
	}

	t.Vulnerable = notVulnerable

	return nil
}

func sessionTicketExtensionLength(serverHello []byte) (int, bool, error) {
	if len(serverHello) < 4 || serverHello[0] != 0x02 {
		return 0, false, errors.New("invalid serverhello handshake")
	}

	bodyLen := int(serverHello[1])<<16 | int(serverHello[2])<<8 | int(serverHello[3])
	if bodyLen < 38 || len(serverHello) < 4+bodyLen {
		return 0, false, errors.New("invalid serverhello length")
	}

	body := serverHello[4 : 4+bodyLen]
	offset := 0

	offset += 2  // version
	offset += 32 // random
	if offset >= len(body) {
		return 0, false, errors.New("invalid session id offset")
	}

	sessionIDLen := int(body[offset])
	offset++
	if offset+sessionIDLen+3 > len(body) {
		return 0, false, errors.New("invalid session id length")
	}

	offset += sessionIDLen
	offset += 2 // cipher
	offset++    // compression

	if offset == len(body) {
		return 0, false, nil
	}

	if offset+2 > len(body) {
		return 0, false, errors.New("invalid extensions length")
	}

	extLen := int(body[offset])<<8 | int(body[offset+1])
	offset += 2
	if offset+extLen > len(body) {
		return 0, false, errors.New("invalid extensions payload")
	}

	end := offset + extLen
	for offset+4 <= end {
		extType := uint16(body[offset])<<8 | uint16(body[offset+1])
		dataLen := int(body[offset+2])<<8 | int(body[offset+3])
		offset += 4
		if offset+dataLen > end {
			return 0, false, fmt.Errorf("invalid extension length for 0x%04x", extType)
		}

		if extType == sessionTicketExtension {
			return dataLen, true, nil
		}

		offset += dataLen
	}

	return 0, false, nil
}
