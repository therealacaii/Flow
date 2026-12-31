//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/iotest"
	"time"
)

// Separate input and output: a rejected request must write zero bytes, even
// if the peer already supplied its whole payload in the same stream.
type fixtureConn struct {
	net.Conn
	input  io.Reader
	output bytes.Buffer
}

func (c *fixtureConn) Read(p []byte) (int, error)  { return c.input.Read(p) }
func (c *fixtureConn) Write(p []byte) (int, error) { return c.output.Write(p) }
func (c *fixtureConn) Close() error                { return nil }
func (c *fixtureConn) SetDeadline(time.Time) error { return nil }

func checkWire(t *testing.T, input, want []byte) {
	t.Helper()
	for _, r := range []io.Reader{bytes.NewReader(input), iotest.OneByteReader(bytes.NewReader(input))} {
		c := &fixtureConn{input: r}
		serve(c, nil, false)
		if !bytes.Equal(c.output.Bytes(), want) {
			t.Fatalf("wire response differs: got %d bytes, want %d", c.output.Len(), len(want))
		}
	}
}

func request(cmd byte, host string, port uint16) []byte {
	b := []byte{0, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x43, 0x33,
		0x84, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0, cmd}
	b = binary.BigEndian.AppendUint16(b, port)
	ip := netip.MustParseAddr(host)
	if ip.Is4() {
		b = append(b, 1)
	} else {
		b = append(b, 3)
	}
	return append(b, ip.AsSlice()...)
}

func TestManagedEcho(t *testing.T) {
	for _, host := range []string{"198.51.100.42", "2001:db8::42"} {
		for cmd, payload := range map[byte][]byte{
			1: []byte("hello"),
			2: {0, 5, 'h', 'e', 'l', 'l', 'o', 0, 2, 0, 255},
		} {
			checkWire(t, append(request(cmd, host, 14444), payload...), append([]byte{0, 0}, payload...))
		}
	}
}

func TestManagedDeniedWritesNothing(t *testing.T) {
	const host = "198.51.100.42"
	for _, cmd := range []byte{1, 2} {
		for _, bad := range []string{"198.51.100.43", "2001:db8::43", "1.1.1.1", "::ffff:198.51.100.42"} {
			checkWire(t, append(request(cmd, bad, 14444), 0, 1, 99), nil)
		}
		checkWire(t, append(request(cmd, host, 14445), 0, 1, 99), nil)
	}
	for _, cmd := range []byte{0, 3, 4, 255} {
		checkWire(t, append(request(cmd, host, 14444), 0, 1, 99), nil)
	}
	for _, offset := range []int{0, 1, 17, 21} {
		b := request(1, host, 14444)
		b[offset]++ // Wrong version, UUID, addons, or domain address type.
		checkWire(t, append(b, 99), nil)
	}
	checkWire(t, request(1, host, 14444)[:25], nil)
	checkWire(t, append(request(2, host, 443), 0, 1, 99), nil)
	checkWire(t, append(request(2, "1.1.1.1", 443), 0, 1, 99), nil)
}

func TestManagedUDPBoundaries(t *testing.T) {
	header := request(2, "2001:db8::42", 14444)
	oversized := append([]byte{16, 1}, bytes.Repeat([]byte{99}, 4097)...)
	for _, invalid := range [][]byte{{0}, {0, 0}, {0, 2, 99}, oversized, {255, 255}} {
		checkWire(t, append(header, invalid...), nil)
	}
	max := append([]byte{16, 0}, make([]byte, 4096)...)
	checkWire(t, append(header, max...), append([]byte{0, 0}, max...))
	allowed := bytes.Repeat([]byte{0, 1, 42}, 64)
	want := append([]byte{0, 0}, allowed...)
	checkWire(t, append(header, append(allowed, 0, 1, 99)...), want)
	checkWire(t, append(header, 0, 1, 42, 0, 2, 99), []byte{0, 0, 0, 1, 42})
}

func TestSOCKSStillEchoes(t *testing.T) {
	checkWire(t, []byte{5, 1, 0, 5, 1, 0, 1, 198, 51, 100, 42, 0x38, 0x6c, 99},
		[]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 99})
}
