package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func (d *DefaultDialer) setFlowOnlinkIPv6(destinations []netip.Addr) error {
	if !C.IsDarwin || d.networkStrategy != nil || !d.dialer6.DisableTFO || len(destinations) > 256 {
		return errors.New("invalid Flow IPv6 neighbor dialer settings")
	}
	d.flowOnlinkIPv6 = make(map[netip.Addr]struct{}, len(destinations))
	for _, address := range destinations {
		if !address.Is6() || address.Is4In6() || !address.IsGlobalUnicast() || address.Zone() != "" {
			return errors.New("Flow IPv6 neighbor destinations must be unscoped unicast IPv6 addresses")
		}
		d.flowOnlinkIPv6[address] = struct{}{}
	}
	return nil
}

func (d *DefaultDialer) flowOnlinkTarget(ctx context.Context, address M.Socksaddr) bool {
	if _, ok := d.flowOnlinkIPv6[address.Addr]; !ok {
		return false
	}
	metadata := adapter.ContextFrom(ctx)
	return metadata != nil && metadata.InboundType == C.TypeTun && !metadata.FakeIP &&
		metadata.Destination.Addr == address.Addr &&
		(!metadata.RouteOriginalDestination.IsValid() || metadata.RouteOriginalDestination.Addr == address.Addr)
}

// Keep the usual egress when its route works. A retry is limited to an exact
// captured address after a direct routing decision and an immediate route error.
func (d *DefaultDialer) dialFlowOnlinkIPv6(ctx context.Context, network string, address M.Socksaddr, routeErr error) (net.Conn, error) {
	if ctx.Err() != nil || !flowRouteMissing(routeErr) {
		return nil, routeErr
	}
	dialer := d.dialer6.Dialer
	if network == "udp" {
		dialer = d.udpDialer6
	}
	conn, err := flowOnlinkDial(ctx, dialer, network, address)
	if err != nil {
		return nil, errors.Join(routeErr, err)
	}
	return conn, nil
}

func flowRouteMissing(err error) bool {
	return errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH)
}

func (d *DefaultDialer) flowOnlinkPacketFallback(ctx context.Context, address M.Socksaddr) (net.PacketConn, error) {
	// A UDP connect checks routing without sending application data. If the
	// ordinary path works, keep the original unconnected listener: a server
	// can legitimately reply from a different port.
	probe, err := d.udpDialer6.DialContext(ctx, "udp6", address.String())
	if err == nil {
		probe.Close()
		return nil, nil
	}
	if !flowRouteMissing(err) {
		return nil, nil
	}
	conn, err := d.dialFlowOnlinkIPv6(ctx, "udp", address, err)
	if err != nil {
		return nil, err
	}
	return d.trackPacketConn(ctx, address, &flowOnlinkPacketConn{Conn: conn, destination: address.AddrPort()}, nil)
}

// A connected UDP socket uses one next hop. The ordinary packet-connection
// interface is retained, but a different IP or port may never use this socket.
type flowOnlinkPacketConn struct {
	net.Conn
	destination netip.AddrPort
}

func (c *flowOnlinkPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	count, err := c.Read(buffer)
	return count, c.RemoteAddr(), err
}

func (c *flowOnlinkPacketConn) WriteTo(buffer []byte, destination net.Addr) (int, error) {
	if M.AddrPortFromNet(destination) != c.destination {
		return 0, errors.New("packet destination does not match the selected Flow IPv6 neighbor")
	}
	return c.Write(buffer)
}
