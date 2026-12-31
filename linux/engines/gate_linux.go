// Built inside the pinned sing-box module, under its GPL license.
// The parent decides policy and quota. Payload never enters the control IPC.
package flowgate

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/unix"
)

const (
	Prefix   = "flow-gate-v3-"
	maxBlock = 32768
	upload   = 1
	download = 2
	retry    = ^uint32(0)
)

var denied = errors.New("Flow admission denied")

type request struct {
	Version     int    `json:"version"`
	Network     string `json:"network"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
}

// Each flow gets a private, ordered request/reply stream. The address is
// only a rendezvous point: the kernel must also identify the parent PID.
func open(tag string, req request) (*gate, error) {
	token, ok := strings.CutPrefix(tag, Prefix)
	if !ok || len(token) != 32 || os.Geteuid() == 0 || os.Getppid() <= 1 {
		return nil, denied
	}
	if _, err := hex.DecodeString(token); err != nil {
		return nil, denied
	}
	body, err := json.Marshal(req)
	if err != nil || len(body) > 1024 {
		return nil, denied
	}
	c, err := net.DialTimeout("unix", "@"+tag, 2*time.Second)
	if err != nil {
		return nil, denied
	}
	keep := false
	defer func() {
		if !keep {
			c.Close()
		}
	}()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return nil, denied
	}
	verified := false
	err = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		verified = err == nil && int(cred.Uid) == os.Geteuid() && cred.Pid > 1 && int(cred.Pid) == os.Getppid()
	})
	if err != nil || !verified || c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
		return nil, denied
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
	if _, err = c.Write(append(frame, body...)); err != nil {
		return nil, denied
	}
	var answer [1]byte
	if _, err = io.ReadFull(c, answer[:]); err != nil || answer[0] != 1 {
		return nil, denied
	}
	keep = true
	return &gate{conn: c}, nil
}

func Ready(tag string) bool {
	g, err := open(tag, request{Version: 3, Network: "hello"})
	if err != nil {
		return false
	}
	g.conn.Close()
	return true
}

// Capture the original socket before any sniffing, while gVisor's TCP
// handshake is still pending. The initial reply is not a routing decision.
func Begin(m adapter.InboundContext) (*gate, error) {
	if m.InboundType != C.TypeTun || !strings.HasPrefix(m.Inbound, Prefix) {
		return nil, nil
	}
	if (m.Network != N.NetworkTCP && m.Network != N.NetworkUDP) ||
		!m.Source.IsIP() || !m.Destination.IsIP() || m.Source.Port == 0 ||
		m.Destination.Port == 0 || m.FakeIP {
		return nil, denied
	}
	if m.Destination.Port == 53 {
		if m.Destination.AddrPort().String() == "172.30.254.2:53" {
			return nil, nil
		}
		return nil, denied
	}
	if m.Protocol == C.ProtocolDNS {
		return nil, denied
	}
	req := request{Version: 3, Network: m.Network, Source: m.Source.AddrPort().String(),
		Destination: m.Destination.AddrPort().String()}
	g, err := open(m.Inbound, req)
	if err != nil {
		return nil, err
	}
	g.original = req
	return g, nil
}

type gate struct {
	conn     net.Conn
	mu       sync.Mutex
	original request
	attached bool
	replies  chan uint32
	closer   io.Closer
	once     sync.Once
	sequence uint64
	awaiting atomic.Uint64
}

func (g *gate) CancelPending() {
	if !g.attached {
		g.conn.Close()
	}
}

func (g *gate) authorize(m adapter.InboundContext) error {
	if !m.Source.IsIP() || !m.Destination.IsIP() || m.FakeIP ||
		g.original.Source != m.Source.AddrPort().String() ||
		g.original.Destination != m.Destination.AddrPort().String() ||
		g.original.Network != m.Network || len(m.Domain) > 253 {
		return denied
	}
	if _, err := g.conn.Write(append([]byte{byte(len(m.Domain))}, m.Domain...)); err != nil {
		return denied
	}
	var answer [1]byte
	if _, err := io.ReadFull(g.conn, answer[:]); err != nil || answer[0] != 1 {
		return denied
	}
	return nil
}

// Read the control channel even while the app is idle. A generation change
// closes it from flowd. Release the associated transport immediately too.
func (g *gate) attach(closer io.Closer) error {
	if err := g.conn.SetDeadline(time.Time{}); err != nil {
		return denied
	}
	g.closer = closer
	g.replies = make(chan uint32, 1)
	g.attached = true
	go func() {
		defer g.close()
		defer close(g.replies)
		var reply [12]byte
		for {
			if _, err := io.ReadFull(g.conn, reply[:]); err != nil {
				return
			}
			// A repeated or unsolicited acknowledgment must never be treated
			// as credit for the next operation, even across a direction change.
			id := binary.BigEndian.Uint64(reply[:8])
			if id == 0 || !g.awaiting.CompareAndSwap(id, 0) {
				return
			}
			select {
			case g.replies <- binary.BigEndian.Uint32(reply[8:]):
			default:
				// The protocol permits one outstanding request at most.
				return
			}
		}
	}()
	return nil
}

func (g *gate) close() error {
	var err error
	g.once.Do(func() {
		g.conn.Close()
		if g.closer != nil {
			err = g.closer.Close()
		}
	})
	return err
}

func (g *gate) grant(direction byte, size int, udp bool) (int, error) {
	if size <= 0 || size > 65535 || (!udp && size > maxBlock) {
		return 0, denied
	}
	var frame [13]byte
	frame[0] = direction
	binary.BigEndian.PutUint32(frame[1:], uint32(size))
	for {
		g.mu.Lock()
		g.sequence++
		if g.sequence == 0 || !g.awaiting.CompareAndSwap(0, g.sequence) {
			g.close()
			g.mu.Unlock()
			return 0, denied
		}
		binary.BigEndian.PutUint64(frame[5:], g.sequence)
		// A partial or timed-out reply can represent a committed debit.
		// Close permanently; only an explicit retry means no bytes spent.
		deadline := time.Now().Add(3 * time.Second)
		err := g.conn.SetWriteDeadline(deadline)
		if err == nil {
			_, err = g.conn.Write(frame[:])
		}
		var n uint32
		var ok bool
		if err == nil {
			select {
			case n, ok = <-g.replies:
			case <-time.After(time.Until(deadline)):
			}
		}
		if !ok || (n != retry && n > uint32(size)) || (udp && n != 0 && n != uint32(size)) {
			g.close()
			g.mu.Unlock()
			return 0, denied
		}
		g.mu.Unlock()
		if n == retry {
			continue
		}
		if n == 0 && !udp {
			return 0, denied
		}
		return int(n), nil
	}
}

// Expose only net.Conn, not the underlying zero-copy or cached reader.
// A sniffed prefix has to go through the same admission as all other data.
type stream struct {
	net.Conn
	gate       *gate
	readMu     sync.Mutex
	writeMu    sync.Mutex
	pending    []byte
	pendingErr error
}

func (g *gate) Stream(conn net.Conn, m adapter.InboundContext) (net.Conn, error) {
	if err := g.authorize(m); err != nil {
		return nil, err
	}
	if err := g.attach(conn); err != nil {
		return nil, err
	}
	return &stream{Conn: conn, gate: g}, nil
}

func (s *stream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.pending) == 0 {
		n, err := s.Conn.Read(p[:min(len(p), maxBlock)])
		if n == 0 {
			return 0, err
		}
		allowed, checkErr := s.gate.grant(upload, n, false)
		if checkErr != nil {
			return 0, checkErr
		}
		if allowed == n {
			return n, err
		}
		s.pending = append([]byte(nil), p[allowed:n]...)
		s.pendingErr = err
		return allowed, nil
	}
	n, err := s.gate.grant(upload, min(len(p), len(s.pending)), false)
	if err != nil {
		return 0, err
	}
	copy(p, s.pending[:n])
	s.pending = s.pending[n:]
	if len(s.pending) == 0 {
		s.pending = nil
		return n, s.pendingErr
	}
	return n, nil
}

func (s *stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	total := 0
	for total < len(p) {
		n, err := s.gate.grant(download, min(len(p)-total, maxBlock), false)
		if err != nil {
			return total, err
		}
		w, err := s.Conn.Write(p[total : total+n])
		total += w
		if err != nil {
			return total, err
		}
		if w != n {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (s *stream) ConnHandshakeSuccess(peer net.Conn) error {
	return N.ReportConnHandshakeSuccess(s.Conn, peer)
}

func (s *stream) HandshakeFailure(err error) error {
	return N.ReportHandshakeFailure(s.Conn, err)
}

func (s *stream) Close() error {
	return s.gate.close()
}

type packets struct {
	N.PacketConn
	gate *gate
	peer M.Socksaddr
}

func (g *gate) Packets(conn N.PacketConn, m adapter.InboundContext) (N.PacketConn, error) {
	if err := g.authorize(m); err != nil {
		return nil, err
	}
	if err := g.attach(conn); err != nil {
		return nil, err
	}
	return &packets{PacketConn: conn, gate: g, peer: m.Destination}, nil
}

func (c *packets) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	for {
		peer, err := c.PacketConn.ReadPacket(b)
		if err != nil {
			return peer, err
		}
		if peer != c.peer {
			b.Truncate(0)
			return peer, denied
		}
		n, err := c.gate.grant(upload, b.Len(), true)
		if err != nil {
			b.Truncate(0)
			return peer, err
		}
		if n > 0 {
			return peer, nil
		}
		b.Truncate(0)
	}
}

func (c *packets) WritePacket(b *buf.Buffer, peer M.Socksaddr) error {
	if peer != c.peer {
		b.Release()
		return denied
	}
	n, err := c.gate.grant(download, b.Len(), true)
	if err != nil || n == 0 {
		b.Release()
		return err
	}
	return c.PacketConn.WritePacket(b, peer)
}

func (c *packets) PacketConnHandshakeSuccess(peer net.PacketConn) error {
	return N.ReportPacketConnHandshakeSuccess(c.PacketConn, peer)
}

func (c *packets) HandshakeFailure(err error) error {
	return N.ReportHandshakeFailure(c.PacketConn, err)
}

func (c *packets) Close() error {
	return c.gate.close()
}
