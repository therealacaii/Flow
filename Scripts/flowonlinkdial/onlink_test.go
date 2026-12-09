package dialer

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFlowOnlinkReachableUDPReceivesRepliesFromAnotherPort(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	server, replies := listen(), listen()
	dst := M.SocksaddrFromNet(server.LocalAddr())
	ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{InboundType: C.TypeTun, Destination: dst})
	d := &DefaultDialer{udpAddr6: "[::1]:0", flowOnlinkIPv6: map[netip.Addr]struct{}{dst.Addr: {}}}
	c, err := d.ListenPacket(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := replies.WriteTo([]byte("reply"), c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	var packet [32]byte
	n, source, err := c.ReadFrom(packet[:])
	if err != nil || string(packet[:n]) != "reply" || source.String() != replies.LocalAddr().String() {
		t.Fatalf("unexpected UDP reply from %v, error %v", source, err)
	}
}

func TestFlowOnlinkChoosesOnlyTheCapturedTUNDestination(t *testing.T) {
	target := netip.MustParseAddr("fd42::10")
	pair := M.SocksaddrFrom(target, 443)
	dialer := DefaultDialer{flowOnlinkIPv6: map[netip.Addr]struct{}{target: {}}}
	routed := adapter.InboundContext{InboundType: C.TypeTun, Destination: pair}
	if !dialer.flowOnlinkTarget(adapter.WithContext(context.Background(), &routed), pair) {
		t.Fatal("configured IPv6 TUN target was ignored")
	}
	for name, metadata := range map[string]adapter.InboundContext{
		"other inbound":  {InboundType: C.TypeDirect, Destination: pair},
		"fake IP":        {InboundType: C.TypeTun, Destination: pair, FakeIP: true},
		"DNS resolution": {InboundType: C.TypeTun, Destination: M.Socksaddr{Fqdn: "test.invalid", Port: 443}},
		"route override": {InboundType: C.TypeTun, Destination: pair, RouteOriginalDestination: M.SocksaddrFrom(netip.MustParseAddr("fd42::11"), 443)},
	} {
		if dialer.flowOnlinkTarget(adapter.WithContext(context.Background(), &metadata), pair) {
			t.Errorf("%s reached the neighbor option", name)
		}
	}
	if dialer.flowOnlinkTarget(adapter.WithContext(context.Background(), &routed), M.SocksaddrFrom(netip.MustParseAddr("fd42::11"), 443)) {
		t.Fatal("neighbor option unexpectedly applied to a different IPv6 destination")
	}
}

type flowOnlinkRecordingConn struct {
	net.Conn
	writes int
}

func (c *flowOnlinkRecordingConn) Write(data []byte) (int, error) {
	c.writes++
	return len(data), nil
}

func TestFlowOnlinkUDPIsLimitedToTheSelectedAddressAndPort(t *testing.T) {
	destination := netip.MustParseAddrPort("[fd42::10]:443")
	wrapped := &flowOnlinkRecordingConn{}
	packet := flowOnlinkPacketConn{Conn: wrapped, destination: destination}
	payload := []byte{1}
	if _, err := packet.WriteTo(payload, net.UDPAddrFromAddrPort(destination)); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []netip.AddrPort{
		netip.MustParseAddrPort("[fd42::10]:444"), netip.MustParseAddrPort("[fd42::11]:443"),
	} {
		if _, err := packet.WriteTo(payload, net.UDPAddrFromAddrPort(addr)); err == nil {
			t.Fatalf("packet was sent to unmatched address %s", addr)
		}
	}
	if wrapped.writes != 1 {
		t.Fatalf("expected one socket write, got %d", wrapped.writes)
	}
}
