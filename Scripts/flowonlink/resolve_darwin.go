package flowonlink

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const (
	maxConcurrentProbes = 4
	maxRememberedPeers  = 64
	probeTimeout        = 900 * time.Millisecond
	confirmedPeerTTL    = time.Second
	failedPeerTTL       = 250 * time.Millisecond
)

var (
	errUnavailable = errors.New("Flow IPv6 neighbor is unavailable")
	peers          = newPeerCache()
)

type peerKey struct {
	target         netip.Addr
	source         netip.Addr
	interfaceIndex int
}

type peer struct {
	linkLocal netip.Addr
	mac       [6]byte
}

type peerLookup struct {
	done   chan struct{}
	result peer
	err    error
	until  time.Time
}

type peerCache struct {
	mu      sync.Mutex
	entries map[peerKey]*peerLookup
	active  int
}

func newPeerCache() *peerCache {
	return &peerCache{entries: make(map[peerKey]*peerLookup)}
}

// begin joins an existing probe or reserves a bounded slot for a new one.
func (c *peerCache) begin(key peerKey, now time.Time) (*peerLookup, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for entry, lookup := range c.entries {
		if !lookup.until.IsZero() && !lookup.until.After(now) {
			delete(c.entries, entry)
		}
	}
	if lookup := c.entries[key]; lookup != nil {
		return lookup, false
	}
	if c.active == maxConcurrentProbes || len(c.entries) == maxRememberedPeers {
		return nil, false
	}
	c.active++
	lookup := &peerLookup{done: make(chan struct{})}
	c.entries[key] = lookup
	return lookup, true
}

func (c *peerCache) finish(lookup *peerLookup, result peer, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.active--
	lookup.result, lookup.err = result, err
	ttl := confirmedPeerTTL
	if err != nil {
		ttl = failedPeerTTL
	}
	lookup.until = time.Now().Add(ttl)
	close(lookup.done)
}

// Resolve looks for a Neighbor Advertisement for this directly connected IPv6
// destination. It returns a scoped link-local next hop only when Darwin has a
// matching link-layer entry for that same neighbor. It never writes routes.
func Resolve(ctx context.Context, target netip.Addr, interfaceIndex int) (local, nextHop netip.Addr, err error) {
	if !target.Is6() || target.Is4In6() || !target.IsGlobalUnicast() || target.Zone() != "" {
		return netip.Addr{}, netip.Addr{}, errUnavailable
	}
	iface, source, err := physicalLink(target, interfaceIndex)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	lookup, leader := peers.begin(peerKey{target: target, source: source, interfaceIndex: interfaceIndex}, time.Now())
	if lookup == nil {
		return netip.Addr{}, netip.Addr{}, errUnavailable
	}
	if leader {
		// The leader's bounded probe runs independently so cancelling its
		// dial does not invalidate the other requests already waiting on it.
		go func() {
			probeCtx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			defer cancel()
			result, err := discover(probeCtx, source, target, iface)
			peers.finish(lookup, result, err)
		}()
	}
	select {
	case <-ctx.Done():
		return netip.Addr{}, netip.Addr{}, ctx.Err()
	case <-lookup.done:
	}
	if lookup.err != nil {
		return netip.Addr{}, netip.Addr{}, lookup.err
	}
	ready, err := knownNextHop(lookup.result, iface.Index)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, err
	}
	if !ready {
		return netip.Addr{}, netip.Addr{}, errUnavailable
	}
	return source.WithZone(iface.Name), lookup.result.linkLocal.WithZone(iface.Name), nil
}

func physicalLink(target netip.Addr, index int) (*net.Interface, netip.Addr, error) {
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	suffix, ethernet := strings.CutPrefix(iface.Name, "en")
	if !ethernet || suffix == "" || strings.Trim(suffix, "0123456789") != "" ||
		iface.Flags&(net.FlagUp|net.FlagMulticast) != net.FlagUp|net.FlagMulticast ||
		iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || !isUnicastMAC(iface.HardwareAddr) {
		return nil, netip.Addr{}, errUnavailable
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, netip.Addr{}, err
	}
	var source netip.Addr
	var onLink bool
	for _, entry := range addresses {
		prefix, parseErr := netip.ParsePrefix(entry.String())
		if parseErr != nil || !prefix.Addr().Is6() {
			continue
		}
		if prefix.Addr().IsLinkLocalUnicast() && !source.IsValid() {
			source = prefix.Addr()
		}
		if prefix.Contains(target) && prefix.Bits() > 0 && prefix.Bits() < 128 && prefix.Addr() != target {
			onLink = true
		}
	}
	if !onLink || !source.IsValid() {
		return nil, netip.Addr{}, errUnavailable
	}
	connected, err := connectedRoute(target, index)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if !connected {
		return nil, netip.Addr{}, errUnavailable
	}
	return iface, source, nil
}

func connectedRoute(target netip.Addr, index int) (bool, error) {
	raw, err := route.FetchRIB(unix.AF_INET6, route.RIBTypeRoute, 0)
	if err != nil {
		return false, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return false, err
	}
	for _, message := range messages {
		entry, ok := message.(*route.RouteMessage)
		if !ok || entry.Index != index || len(entry.Addrs) <= unix.RTAX_NETMASK ||
			entry.Flags&unix.RTF_UP == 0 || entry.Flags&(unix.RTF_GATEWAY|unix.RTF_HOST|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			continue
		}
		destination, dstOK := entry.Addrs[unix.RTAX_DST].(*route.Inet6Addr)
		mask, maskOK := entry.Addrs[unix.RTAX_NETMASK].(*route.Inet6Addr)
		link, linkOK := entry.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if !dstOK || !maskOK || !linkOK || link.Index != index || !netip.AddrFrom16(destination.IP).IsGlobalUnicast() {
			continue
		}
		bits, total := net.IPMask(mask.IP[:]).Size()
		if total == 128 && bits > 0 && bits < 128 && netip.PrefixFrom(netip.AddrFrom16(destination.IP), bits).Contains(target) {
			return true, nil
		}
	}
	return false, nil
}

func isUnicastMAC(mac []byte) bool {
	return len(mac) == 6 && mac[0]&1 == 0 && [6]byte(mac) != [6]byte{}
}

func solicitationBody(target netip.Addr, mac []byte) ([]byte, [16]byte) {
	body := make([]byte, 32)
	body[0] = 135
	copy(body[8:24], target.AsSlice())
	body[24], body[25] = 1, 1
	copy(body[26:], mac)
	group := [16]byte{0: 0xff, 1: 0x02, 11: 0x01, 12: 0xff}
	copy(group[13:], target.AsSlice()[13:])
	return body, group
}

func advertisement(body []byte, sender, target netip.Addr) (peer, bool) {
	if !sender.IsLinkLocalUnicast() || len(body) < 32 || body[0] != 136 || body[1] != 0 ||
		body[4]&0x40 == 0 || !bytes.Equal(body[8:24], target.AsSlice()) {
		return peer{}, false
	}
	var mac [6]byte
	found := false
	for options := body[24:]; len(options) > 0; {
		if len(options) < 2 || options[1] == 0 {
			return peer{}, false
		}
		size := int(options[1]) * 8
		if size > len(options) {
			return peer{}, false
		}
		if options[0] == 2 {
			if found || size != 8 || !isUnicastMAC(options[2:size]) {
				return peer{}, false
			}
			mac = [6]byte(options[2:size])
			found = true
		}
		options = options[size:]
	}
	return peer{linkLocal: sender, mac: mac}, found
}

func expectedPacket(control []byte, source netip.Addr, index int) bool {
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return false
	}
	var destinationOK, hopLimitOK bool
	for _, message := range messages {
		if message.Header.Level != unix.IPPROTO_IPV6 {
			continue
		}
		switch message.Header.Type {
		case unix.IPV6_PKTINFO:
			data := message.Data
			if len(data) == 20 {
				destination := [16]byte(data[:16])
				// Darwin can embed the link-local scope in bytes 2 and 3.
				destination[2], destination[3] = 0, 0
				destinationOK = int(binary.NativeEndian.Uint32(data[16:])) == index &&
					destination == source.As16()
			}
		case unix.IPV6_HOPLIMIT:
			hopLimitOK = len(message.Data) == 4 && binary.NativeEndian.Uint32(message.Data) == 255
		}
	}
	return destinationOK && hopLimitOK
}

func discover(ctx context.Context, source, target netip.Addr, iface *net.Interface) (peer, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return peer{}, err
	}
	defer unix.Close(fd)
	for option, value := range map[int]int{
		unix.IPV6_BOUND_IF: iface.Index, unix.IPV6_MULTICAST_IF: iface.Index,
		unix.IPV6_MULTICAST_HOPS: 255, unix.IPV6_RECVPKTINFO: 1, unix.IPV6_RECVHOPLIMIT: 1,
	} {
		if err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, option, value); err != nil {
			return peer{}, err
		}
	}
	scope := uint32(iface.Index)
	if err = unix.Bind(fd, &unix.SockaddrInet6{Addr: source.As16(), ZoneId: scope}); err != nil {
		return peer{}, err
	}
	body, group := solicitationBody(target, iface.HardwareAddr)
	if err = unix.Sendto(fd, body, unix.MSG_DONTWAIT, &unix.SockaddrInet6{Addr: group, ZoneId: scope}); err != nil {
		return peer{}, err
	}
	packet := make([]byte, 1500)
	ancillary := make([]byte, 256)
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		ready, pollErr := unix.Poll(poll, 50)
		if pollErr == unix.EINTR || ready == 0 && pollErr == nil {
			continue
		}
		if pollErr != nil {
			return peer{}, pollErr
		}
		n, controlSize, flags, from, receiveErr := unix.Recvmsg(fd, packet, ancillary, unix.MSG_DONTWAIT)
		if receiveErr == unix.EINTR || receiveErr == unix.EAGAIN {
			continue
		}
		if receiveErr != nil {
			return peer{}, receiveErr
		}
		sender, ok := from.(*unix.SockaddrInet6)
		if !ok || (sender.ZoneId != 0 && sender.ZoneId != scope) ||
			flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || !expectedPacket(ancillary[:controlSize], source, iface.Index) {
			continue
		}
		senderIP := sender.Addr
		if netip.AddrFrom16(senderIP).IsLinkLocalUnicast() {
			senderIP[2], senderIP[3] = 0, 0
		}
		result, valid := advertisement(packet[:n], netip.AddrFrom16(senderIP), target)
		if valid && [6]byte(iface.HardwareAddr) != result.mac {
			return result, verifyNeighbor(ctx, fd, result, iface.Index)
		}
	}
	return peer{}, ctx.Err()
}

func knownNextHop(found peer, index int) (bool, error) {
	kind := route.RIBType(unix.NET_RT_FLAGS)
	raw, err := route.FetchRIB(unix.AF_INET6, kind, unix.RTF_LLINFO)
	if err != nil {
		return false, err
	}
	messages, err := route.ParseRIB(kind, raw)
	if err != nil {
		return false, err
	}
	for _, message := range messages {
		result, ok := message.(*route.RouteMessage)
		if !ok || result.Index != index || len(result.Addrs) <= unix.RTAX_GATEWAY ||
			result.Flags&(unix.RTF_UP|unix.RTF_HOST|unix.RTF_LLINFO) != unix.RTF_UP|unix.RTF_HOST|unix.RTF_LLINFO ||
			result.Flags&(unix.RTF_GATEWAY|unix.RTF_REJECT|unix.RTF_BLACKHOLE) != 0 {
			continue
		}
		destination, ok := result.Addrs[unix.RTAX_DST].(*route.Inet6Addr)
		if !ok || destination.ZoneID != 0 && destination.ZoneID != index ||
			!netip.AddrFrom16(destination.IP).IsLinkLocalUnicast() {
			continue
		}
		host := destination.IP
		host[2], host[3] = 0, 0
		address := netip.AddrFrom16(host)
		next, ok := result.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
		if address == found.linkLocal &&
			ok && next.Index == index && bytes.Equal(next.Addr, found.mac[:]) {
			return true, nil
		}
	}
	return false, nil
}

func verifyNeighbor(ctx context.Context, fd int, found peer, index int) error {
	ready, err := knownNextHop(found, index)
	if err != nil || ready {
		return err
	}
	// Sending a link-local echo request lets the kernel learn the neighbor
	// through normal NDP. Its response is not required.
	var echo [8]byte
	echo[0] = 128
	if err = unix.Sendto(fd, echo[:], unix.MSG_DONTWAIT,
		&unix.SockaddrInet6{Addr: found.linkLocal.As16(), ZoneId: uint32(index)}); err != nil && err != unix.EAGAIN {
		return err
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", errUnavailable, ctx.Err())
		case <-ticker.C:
			ready, err = knownNextHop(found, index)
			if err != nil || ready {
				return err
			}
		}
	}
}
