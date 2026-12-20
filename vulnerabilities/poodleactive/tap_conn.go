package poodleactive

import (
	"encoding/binary"
	"errors"
	"net"
)

var errFinishedIntercepted = errors.New("poodleactive: finished record intercepted")

const (
	tlsRecordTypeChangeCipherSpec uint8 = 0x14
	tlsRecordTypeAlert            uint8 = 0x15
	tlsRecordTypeHandshake        uint8 = 0x16
	tlsRecordTypeApplicationData  uint8 = 0x17

	tlsHandshakeTypeServerHello uint8 = 0x02

	maxCipherTailSize = 16
)

// handshakeTapConn wraps a net.Conn to observe handshake parameters, track
// post-ChangeCipherSpec record sequence numbers and CBC IV tails, and
// optionally intercept and rewrite the client's first encrypted Finished record.
type handshakeTapConn struct {
	net.Conn

	serverVersion        uint16
	serverRandom         []byte
	cipherSuite          uint16
	gotServerHello       bool
	serverEncrypted      bool
	serverSeq            uint64
	serverLastCipherTail []byte
	serverRecordBuf      []byte
	serverHandshakeBuf   []byte

	clientEncrypted      bool
	clientSeq            uint64
	clientLastCipherTail []byte
	clientRecordBuf      []byte

	interceptFinished func(recType uint8, recBody []byte) ([]byte, error)
	intercepted       bool
}

func (c *handshakeTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observeServerBytes(p[:n])
	}

	return n, err
}

func (c *handshakeTapConn) Write(p []byte) (int, error) {
	if c.interceptFinished == nil {
		c.observeClientBytes(p)

		return c.Conn.Write(p)
	}

	if c.intercepted {
		return 0, errFinishedIntercepted
	}

	c.clientRecordBuf = append(c.clientRecordBuf, p...)
	var out []byte

	for len(c.clientRecordBuf) >= 5 {
		recType := c.clientRecordBuf[0]
		length := int(binary.BigEndian.Uint16(c.clientRecordBuf[3:5]))
		recTotal := 5 + length
		if len(c.clientRecordBuf) < recTotal {
			break
		}

		rawRecord := c.clientRecordBuf[:recTotal]
		recBody := c.clientRecordBuf[5:recTotal]

		if c.clientEncrypted {
			crafted, err := c.interceptFinished(recType, recBody)
			if err != nil {
				return 0, err
			}

			out = append(out, crafted...)
			c.clientRecordBuf = c.clientRecordBuf[recTotal:]
			c.intercepted = true

			if _, writeErr := c.Conn.Write(out); writeErr != nil {
				return 0, writeErr
			}

			return 0, errFinishedIntercepted
		}

		out = append(out, rawRecord...)
		if recType == tlsRecordTypeChangeCipherSpec {
			c.clientEncrypted = true
		}

		c.clientRecordBuf = c.clientRecordBuf[recTotal:]
	}

	if len(out) > 0 {
		if _, err := c.Conn.Write(out); err != nil {
			return 0, err
		}
	}

	return len(p), nil
}

func (c *handshakeTapConn) observeServerBytes(data []byte) {
	c.serverRecordBuf = append(c.serverRecordBuf, data...)

	for len(c.serverRecordBuf) >= 5 {
		recType := c.serverRecordBuf[0]
		length := int(binary.BigEndian.Uint16(c.serverRecordBuf[3:5]))
		recTotal := 5 + length
		if len(c.serverRecordBuf) < recTotal {
			break
		}

		recBody := c.serverRecordBuf[5:recTotal]
		if !c.serverEncrypted {
			switch recType {
			case tlsRecordTypeHandshake:
				c.serverHandshakeBuf = append(c.serverHandshakeBuf, recBody...)
				c.parseServerHandshakeMessages()
			case tlsRecordTypeChangeCipherSpec:
				c.serverEncrypted = true
			}
		} else {
			c.serverSeq++
			c.serverLastCipherTail = copyCipherTail(c.serverLastCipherTail, recBody)
		}

		c.serverRecordBuf = c.serverRecordBuf[recTotal:]
	}
}

func (c *handshakeTapConn) observeClientBytes(data []byte) {
	c.clientRecordBuf = append(c.clientRecordBuf, data...)

	for len(c.clientRecordBuf) >= 5 {
		recType := c.clientRecordBuf[0]
		length := int(binary.BigEndian.Uint16(c.clientRecordBuf[3:5]))
		recTotal := 5 + length
		if len(c.clientRecordBuf) < recTotal {
			break
		}

		recBody := c.clientRecordBuf[5:recTotal]
		if !c.clientEncrypted {
			if recType == tlsRecordTypeChangeCipherSpec {
				c.clientEncrypted = true
			}
		} else {
			c.clientSeq++
			c.clientLastCipherTail = copyCipherTail(c.clientLastCipherTail, recBody)
		}

		c.clientRecordBuf = c.clientRecordBuf[recTotal:]
	}
}

func (c *handshakeTapConn) parseServerHandshakeMessages() {
	for len(c.serverHandshakeBuf) >= 4 {
		msgType := c.serverHandshakeBuf[0]
		msgLen := int(c.serverHandshakeBuf[1])<<16 | int(c.serverHandshakeBuf[2])<<8 | int(c.serverHandshakeBuf[3])
		msgTotal := 4 + msgLen
		if len(c.serverHandshakeBuf) < msgTotal {
			break
		}

		body := c.serverHandshakeBuf[4:msgTotal]
		if msgType == tlsHandshakeTypeServerHello && !c.gotServerHello {
			c.parseServerHello(body)
		}

		c.serverHandshakeBuf = c.serverHandshakeBuf[msgTotal:]
	}
}

func (c *handshakeTapConn) parseServerHello(body []byte) {
	if len(body) < 38 {
		return
	}

	version := binary.BigEndian.Uint16(body[0:2])
	random := append([]byte(nil), body[2:34]...)
	sessionIDLen := int(body[34])

	suiteOffset := 35 + sessionIDLen
	if suiteOffset+2 > len(body) {
		return
	}

	c.serverVersion = version
	c.serverRandom = random
	c.cipherSuite = binary.BigEndian.Uint16(body[suiteOffset : suiteOffset+2])
	c.gotServerHello = true
}

func copyCipherTail(dst, recBody []byte) []byte {
	if len(recBody) == 0 {
		return dst
	}

	start := 0
	if len(recBody) > maxCipherTailSize {
		start = len(recBody) - maxCipherTailSize
	}

	tail := recBody[start:]
	dst = append(dst[:0], tail...)

	return dst
}
