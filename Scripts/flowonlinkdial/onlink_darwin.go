package dialer

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"

	"github.com/sagernet/sing-box/common/flowonlink"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"golang.org/x/sys/unix"
)

func flowOnlinkDial(ctx context.Context, dialer net.Dialer, network string, address M.Socksaddr) (net.Conn, error) {
	if dialer.LocalAddr != nil {
		return nil, errors.New("Flow IPv6 neighbor requires automatic source selection")
	}
	dialer.Control = control.Append(dialer.Control, func(_ string, _ string, conn syscall.RawConn) error {
		var index int
		err := control.Raw(conn, func(fd uintptr) error {
			var err error
			index, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF)
			return err
		})
		if err != nil {
			return err
		}
		if index == 0 {
			return errors.New("Flow IPv6 neighbor requires an interface-bound socket")
		}

		source, neighbor, err := flowonlink.Resolve(ctx, address.Addr, index)
		if err != nil {
			return err
		}
		if !source.IsLinkLocalUnicast() || !neighbor.IsLinkLocalUnicast() {
			return errors.New("Flow IPv6 neighbor did not return a link-local address")
		}
		// Encode Darwin sockaddr_in6 for the binary socket option. The scope
		// is the already-bound interface, never a value taken from the network.
		var nextHop [unix.SizeofSockaddrInet6]byte
		nextHop[0] = byte(len(nextHop))
		nextHop[1] = unix.AF_INET6
		ip := neighbor.As16()
		copy(nextHop[8:24], ip[:])
		binary.NativeEndian.PutUint32(nextHop[24:], uint32(index))
		return control.Raw(conn, func(fd uintptr) error {
			// Keep return traffic on the verified link-local path as well.
			if err := unix.Bind(int(fd), &unix.SockaddrInet6{Addr: source.As16(), ZoneId: uint32(index)}); err != nil {
				return err
			}
			return unix.SetsockoptString(int(fd), unix.IPPROTO_IPV6, unix.IPV6_NEXTHOP, string(nextHop[:]))
		})
	})
	return dialer.DialContext(ctx, network, address.String())
}
