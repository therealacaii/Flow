// This adapter is built inside the pinned sing-box module under its GPL license.
package tun

import (
	"errors"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

func useFlowTunnel(options *tun.Options) error {
	const fd = 3
	if options.Name != "flowtun0" || options.NetNs != "" || options.AutoRoute ||
		options.DNSModeOrDefault() != tun.DNSModeDisabled || options.MTU != 1400 {
		return errors.New("invalid Flow tunnel settings")
	}
	ifr, err := unix.NewIfreq(options.Name)
	if err != nil {
		return err
	}
	if err = unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr); err != nil {
		return err
	}
	const mask = unix.IFF_TUN | unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_VNET_HDR | unix.IFF_MULTI_QUEUE
	if ifr.Name() != options.Name || ifr.Uint16()&mask != unix.IFF_TUN|unix.IFF_NO_PI {
		return errors.New("unexpected Flow tunnel descriptor")
	}
	unix.CloseOnExec(fd)
	if err = unix.SetNonblock(fd, true); err != nil {
		return err
	}
	options.FileDescriptor = fd
	options.GSO = false
	options.EXP_ExternalConfiguration = true
	return nil
}
