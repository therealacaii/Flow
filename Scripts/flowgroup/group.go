// Package flowgroup selects a healthy Flow rule destination without restarting the router.
package flowgroup

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const pause = "flow-pause"

type Options struct {
	Members  []string            `json:"members"`
	Networks map[string][]string `json:"networks,omitempty"`
	Mode     string              `json:"mode"`
	Direct   bool                `json:"direct_if_down,omitempty"`
}

type Status struct {
	Selected    string `json:"selected"`
	Reason      string `json:"reason"`
	UDPSelected string `json:"udp_selected"`
	UDPReason   string `json:"udp_reason"`
}

type selection struct {
	selected, reason string
	challenger       string
	betterRounds     int
	members          map[string]health
}

func starting() selection {
	return selection{selected: pause, reason: "checking", members: make(map[string]health)}
}

var registry sync.Map

func Snapshot() map[string]Status {
	result := make(map[string]Status)
	registry.Range(func(key, v any) bool {
		group := v.(*Group)
		group.mu.RLock()
		result[key.(string)] = Status{group.tcp.selected, group.tcp.reason, group.udp.selected, group.udp.reason}
		group.mu.RUnlock()
		return true
	})
	return result
}

func Register(reg *outbound.Registry) {
	outbound.Register[Options](reg, "flow-group", New)
}

type health struct {
	delay        uint16
	misses, wins int
	available    bool
}

type Group struct {
	outbound.Adapter
	ctx       context.Context
	cancel    context.CancelFunc
	manager   adapter.OutboundManager
	opts      Options
	endpoints map[string]adapter.Outbound
	mu        sync.RWMutex
	tcp, udp  selection
	done      sync.WaitGroup
}

var _ adapter.OutboundGroup = (*Group)(nil)

func New(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts Options) (adapter.Outbound, error) {
	if len(opts.Members) > 32 || (opts.Mode != "ordered" && opts.Mode != "fastest") {
		return nil, fmt.Errorf("invalid flow group")
	}
	deps := append([]string{pause}, opts.Members...)
	if opts.Direct {
		deps = append(deps, "direct")
	}
	session, cancel := context.WithCancel(ctx)
	return &Group{Adapter: outbound.NewAdapter("flow-group", tag, []string{N.NetworkTCP, N.NetworkUDP}, deps), ctx: session, cancel: cancel,
		manager: service.FromContext[adapter.OutboundManager](ctx), opts: opts, endpoints: map[string]adapter.Outbound{},
		tcp: starting(), udp: starting()}, nil
}

func (g *Group) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		for _, tag := range g.Dependencies() {
			entry, ok := g.manager.Outbound(tag)
			if !ok {
				return fmt.Errorf("missing flow group member")
			}
			g.endpoints[tag] = entry
		}
	case adapter.StartStateStarted:
		registry.Store(g.Tag(), g)
		g.done.Add(1)
		go func() {
			defer g.done.Done()
			for g.ctx.Err() == nil {
				g.update("https://www.apple.com/library/test/success.html", M.ParseSocksaddr("1.1.1.1:53"))
				timer := time.NewTimer(30 * time.Second)
				select {
				case <-g.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}()
	}
	return nil
}

// A UDP health check sends a root NS query, using no user hostnames. A matching
// DNS response verifies that the member actually returned a datagram.
func udpCheck(ctx context.Context, address M.Socksaddr, member adapter.Outbound) (uint16, error) {
	started := time.Now()
	conn, err := member.DialContext(ctx, N.NetworkUDP, address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	query := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	if _, err := rand.Read(query[:2]); err != nil {
		return 0, err
	}
	if _, err = conn.Write(query); err != nil {
		return 0, err
	}
	var reply [512]byte
	n, err := conn.Read(reply[:])
	if err != nil {
		return 0, err
	}
	if n < len(query) || binary.BigEndian.Uint16(reply[:2]) != binary.BigEndian.Uint16(query[:2]) || reply[2]&0x80 == 0 {
		return 0, fmt.Errorf("invalid datagram response")
	}
	return uint16(time.Since(started).Milliseconds()), nil
}

func (g *Group) update(probeURL string, udpAddress M.Socksaddr) {
	// Limit expensive handshakes, including for large subscriptions.
	sem := make(chan struct{}, 4)
	type sample struct {
		tag, network string
		delay        uint16
		ok           bool
	}
	samples := make(chan sample, 2*len(g.opts.Members))
	count := 0
	for _, tag := range g.opts.Members {
		endpoint := g.endpoints[tag]
		for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
			if allowed, limited := g.opts.Networks[tag]; limited && !slices.Contains(allowed, network) {
				continue
			}
			if !slices.Contains(endpoint.Network(), network) {
				continue
			}
			count++
			go func() {
				result := sample{tag: tag, network: network}
				defer func() { samples <- result }()
				select {
				case sem <- struct{}{}:
				case <-g.ctx.Done():
					return
				}
				defer func() { <-sem }()
				ctx, cancel := context.WithTimeout(g.ctx, 6*time.Second)
				defer cancel()
				var err error
				if network == N.NetworkUDP {
					result.delay, err = udpCheck(ctx, udpAddress, endpoint)
				} else {
					result.delay, err = urltest.URLTest(ctx, probeURL, endpoint)
				}
				result.ok = err == nil
			}()
		}
	}
	// Publish the completed round atomically, retaining different streaks per transport.
	incoming := make([]sample, 0, count)
	for range count {
		incoming = append(incoming, <-samples)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, s := range incoming {
		state := &g.tcp
		if s.network == N.NetworkUDP {
			state = &g.udp
		}
		h := state.members[s.tag]
		if s.ok {
			h.delay = s.delay
			h.wins++
			h.misses = 0
			h.available = true
		} else {
			h.wins = 0
			h.misses++
			if h.misses >= 2 {
				h.available = false
			}
		}
		state.members[s.tag] = h
	}
	g.choose(&g.tcp)
	g.choose(&g.udp)
}

func (g *Group) choose(state *selection) {
	old := state.selected
	best := ""
	for _, tag := range g.opts.Members {
		h := state.members[tag]
		if !h.available {
			continue
		}
		if best == "" || (g.opts.Mode == "fastest" && h.delay < state.members[best].delay) {
			best = tag
		}
	}

	reason := "first"
	if best == "" {
		best = pause
		if g.opts.Direct {
			best = "direct"
		}
		reason = "unavailable"
	} else if current := state.members[old]; current.available && old != best {
		// Require two successes to replace an available server. Small RTT
		// variations must not divert new connections on every health check.
		if g.opts.Mode == "fastest" {
			if int(current.delay)-int(state.members[best].delay) < 50 {
				state.challenger, state.betterRounds = "", 0
				return
			}
			if state.challenger != best {
				state.challenger, state.betterRounds = best, 0
			}
			state.betterRounds++
			if state.betterRounds < 2 {
				return
			}
		} else if state.members[best].wins < 2 {
			return
		}
		if g.opts.Mode == "fastest" {
			reason = "faster"
		} else {
			reason = "primary_back"
		}
	} else if old != "direct" && old != pause && old != best {
		reason = "failover"
	} else if state.reason == "unavailable" {
		reason = "recovered"
	}
	state.challenger, state.betterRounds = "", 0
	if old != best || state.reason == "checking" {
		state.selected, state.reason = best, reason
	}
}

func (g *Group) Close() error {
	g.cancel()
	g.done.Wait()
	registry.CompareAndDelete(g.Tag(), g)
	return nil
}
func (g *Group) All() []string { return g.Dependencies() }
func (g *Group) Selected(network string) adapter.Outbound {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if network == N.NetworkUDP {
		return g.endpoints[g.udp.selected]
	}
	return g.endpoints[g.tcp.selected]
}

// Existing connections finish on the server that opened them.
func (g *Group) AttachConnection(io.Closer) func() { return func() {} }
func (g *Group) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	return g.Selected(network).DialContext(ctx, network, dst)
}
func (g *Group) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	return g.Selected(N.NetworkUDP).ListenPacket(ctx, dst)
}
