package ticketbleed

import (
	"errors"
	"testing"

	"github.com/jsandas/tls-simulator/ftls"
	"github.com/jsandas/tls-simulator/simulator"
)

func TestCheckVulnerableWhenSessionTicketExtensionCarriesData(t *testing.T) {
	old := performHandshakeFunc
	performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
		return &simulator.TLSHandshakeResult{
			ServerHello: &ftls.ServerHelloMsg{
				Original: serverHelloWithTicketExtension(2),
			},
		}, nil
	}
	t.Cleanup(func() { performHandshakeFunc = old })

	var check Ticketbleed

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != vulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", vulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenSessionTicketExtensionEmpty(t *testing.T) {
	old := performHandshakeFunc
	performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
		return &simulator.TLSHandshakeResult{
			ServerHello: &ftls.ServerHelloMsg{
				Original: serverHelloWithTicketExtension(0),
			},
		}, nil
	}
	t.Cleanup(func() { performHandshakeFunc = old })

	var check Ticketbleed

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckNotVulnerableWhenSessionTicketExtensionMissing(t *testing.T) {
	old := performHandshakeFunc
	performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
		return &simulator.TLSHandshakeResult{
			ServerHello: &ftls.ServerHelloMsg{
				Original: serverHelloWithNoExtensions(),
			},
		}, nil
	}
	t.Cleanup(func() { performHandshakeFunc = old })

	var check Ticketbleed

	err := check.Check("example.com", "443")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if check.Vulnerable != notVulnerable {
		t.Fatalf("expected vulnerable=%s, got %s", notVulnerable, check.Vulnerable)
	}
}

func TestCheckPropagatesErrors(t *testing.T) {
	old := performHandshakeFunc
	performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
		return nil, errors.New("handshake error")
	}
	t.Cleanup(func() { performHandshakeFunc = old })

	var check Ticketbleed

	err := check.Check("example.com", "443")
	if err == nil {
		t.Fatal("expected handshake error")
	}

	if check.Vulnerable != testFailed {
		t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
	}
}

func TestSessionTicketExtensionLength(t *testing.T) {
	length, present, err := sessionTicketExtensionLength(serverHelloWithTicketExtension(3))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	if !present {
		t.Fatal("expected extension to be present")
	}

	if length != 3 {
		t.Fatalf("expected extension length 3, got %d", length)
	}
}

func serverHelloWithNoExtensions() []byte {
	body := make([]byte, 0, 38)
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session id len
	body = append(body, 0x00, 0x2F) // cipher
	body = append(body, 0x00)       // compression

	handshake := make([]byte, 4)
	handshake[0] = 0x02
	handshake[1] = byte(len(body) >> 16)
	handshake[2] = byte(len(body) >> 8)
	handshake[3] = byte(len(body))

	return append(handshake, body...)
}

func serverHelloWithTicketExtension(extDataLen int) []byte {
	body := make([]byte, 0, 64)
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session id len
	body = append(body, 0x00, 0x2F) // cipher
	body = append(body, 0x00)       // compression

	ext := make([]byte, 0, 4+extDataLen)
	ext = append(ext, 0x00, 0x23)
	ext = append(ext, byte(extDataLen>>8), byte(extDataLen))
	for i := 0; i < extDataLen; i++ {
		ext = append(ext, 0x41)
	}

	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	handshake := make([]byte, 4)
	handshake[0] = 0x02
	handshake[1] = byte(len(body) >> 16)
	handshake[2] = byte(len(body) >> 8)
	handshake[3] = byte(len(body))

	return append(handshake, body...)
}
