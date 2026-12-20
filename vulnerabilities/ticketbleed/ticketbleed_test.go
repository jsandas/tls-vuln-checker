package ticketbleed

import (
	"errors"
	"strings"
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

func TestCheckMissingAndMalformedServerHello(t *testing.T) {
	t.Run("nil result", func(t *testing.T) {
		old := performHandshakeFunc
		performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
			return nil, nil
		}
		t.Cleanup(func() { performHandshakeFunc = old })

		var check Ticketbleed

		err := check.Check("example.com", "443")
		if err == nil || !strings.Contains(err.Error(), "missing serverhello") {
			t.Fatalf("expected missing serverhello error, got %v", err)
		}

		if check.Vulnerable != testFailed {
			t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
		}
	})

	t.Run("nil serverhello field", func(t *testing.T) {
		old := performHandshakeFunc
		performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
			return &simulator.TLSHandshakeResult{ServerHello: nil}, nil
		}
		t.Cleanup(func() { performHandshakeFunc = old })

		var check Ticketbleed

		err := check.Check("example.com", "443")
		if err == nil || !strings.Contains(err.Error(), "missing serverhello") {
			t.Fatalf("expected missing serverhello error, got %v", err)
		}

		if check.Vulnerable != testFailed {
			t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
		}
	})

	t.Run("malformed serverhello bytes", func(t *testing.T) {
		old := performHandshakeFunc
		performHandshakeFunc = func(uint16, []uint16, []ftls.CurveID, string) (*simulator.TLSHandshakeResult, error) {
			return &simulator.TLSHandshakeResult{
				ServerHello: &ftls.ServerHelloMsg{
					Original: []byte{0x01, 0x00, 0x00, 0x00},
				},
			}, nil
		}
		t.Cleanup(func() { performHandshakeFunc = old })

		var check Ticketbleed

		err := check.Check("example.com", "443")
		if err == nil {
			t.Fatal("expected parse error")
		}

		if check.Vulnerable != testFailed {
			t.Fatalf("expected vulnerable=%s, got %s", testFailed, check.Vulnerable)
		}
	})
}

func TestSessionTicketExtensionLengthCases(t *testing.T) {
	wrap := func(body []byte) []byte {
		h := []byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
		return append(h, body...)
	}

	baseBody := func() []byte {
		b := make([]byte, 0, 64)
		b = append(b, 0x03, 0x03)
		b = append(b, make([]byte, 32)...)
		b = append(b, 0x00)       // session id len
		b = append(b, 0x00, 0x2F) // cipher
		b = append(b, 0x00)       // compression
		return b
	}

	errCases := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "too short",
			data: []byte{0x02, 0x00},
			want: "invalid serverhello handshake",
		},
		{
			name: "wrong handshake type",
			data: []byte{0x01, 0x00, 0x00, 0x26},
			want: "invalid serverhello handshake",
		},
		{
			name: "bodyLen less than 38",
			data: wrap(make([]byte, 10)),
			want: "invalid serverhello length",
		},
		{
			name: "truncated body",
			data: []byte{0x02, 0x00, 0x00, 0x30, 0x03, 0x03},
			want: "invalid serverhello length",
		},
		{
			name: "invalid session id length",
			data: func() []byte {
				b := baseBody()
				b[34] = 32
				return wrap(b)
			}(),
			want: "invalid session id length",
		},
		{
			name: "invalid extensions length",
			data: wrap(append(baseBody(), 0x00)),
			want: "invalid extensions length",
		},
		{
			name: "invalid extensions payload",
			data: wrap(append(baseBody(), 0x00, 0x10, 0x00, 0x23)),
			want: "invalid extensions payload",
		},
		{
			name: "extension data exceeds extensions end",
			data: wrap(append(baseBody(), 0x00, 0x05, 0x00, 0x23, 0x00, 0x10, 0x41)),
			want: "invalid extension length for 0x0023",
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := sessionTicketExtensionLength(tc.data)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}

	t.Run("multiple extensions finds session ticket after other extension", func(t *testing.T) {
		b := baseBody()
		ext := []byte{
			0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
			0x00, 0x23, 0x00, 0x02, 0x41, 0x42, // session_ticket
		}
		b = append(b, byte(len(ext)>>8), byte(len(ext)))
		b = append(b, ext...)

		length, present, err := sessionTicketExtensionLength(wrap(b))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if !present || length != 2 {
			t.Fatalf("expected present=true length=2, got present=%v length=%d", present, length)
		}
	})

	t.Run("extensions present without session ticket", func(t *testing.T) {
		b := baseBody()
		ext := []byte{0xff, 0x01, 0x00, 0x01, 0x00}
		b = append(b, byte(len(ext)>>8), byte(len(ext)))
		b = append(b, ext...)

		length, present, err := sessionTicketExtensionLength(wrap(b))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if present || length != 0 {
			t.Fatalf("expected present=false length=0, got present=%v length=%d", present, length)
		}
	})
}
