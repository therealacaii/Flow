package flowtun

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

const (
	guardFDEnv     = "POTOK_TUN_GUARD_FD"
	inheritedFDEnv = "POTOK_TUN_INHERITED_FD"
	guardFD        = 3
	inheritedTunFD = 4
	frameTunnel    = 'T' // One byte and the TUN descriptor via SCM_RIGHTS.
	frameReady     = 'R' // The interface and packet stack have started.
	sysProtoCtl    = 2
	utunOptIfName  = 2
)

// Guard is present only on a router started by the privileged Flow host.
type Guard struct {
	socket    int
	inherited bool
	staged    bool
}

func Prepare(options *tun.Options, native bool) (Guard, error) {
	control, guarded := os.LookupEnv(guardFDEnv)
	inherited, restart := os.LookupEnv(inheritedFDEnv)
	_, staged := os.LookupEnv("POTOK_TUN_STAGED")
	if staged && !restart {
		return Guard{}, fmt.Errorf("policy staging requires retained interface")
	}
	if !guarded && !restart {
		return Guard{}, nil
	}
	if !native || !options.AutoRoute || os.Geteuid() != 0 || control != "3" || (restart && inherited != "4") {
		return Guard{}, fmt.Errorf("invalid Flow TUN guard launch")
	}
	if err := validateControl(guardFD); err != nil {
		return Guard{}, err
	}
	unix.CloseOnExec(guardFD)
	if restart {
		name, err := tunnelName(inheritedTunFD)
		if err != nil {
			return Guard{}, err
		}
		if options.InterfaceMonitor == nil {
			return Guard{}, fmt.Errorf("missing Flow TUN interface monitor")
		}
		unix.CloseOnExec(inheritedTunFD)
		options.Name = name
		options.FileDescriptor = inheritedTunFD
		options.EXP_ExternalConfiguration = true
		// NativeTun.Start skips registration in external configuration mode.
		options.InterfaceMonitor.RegisterMyInterface(name)
	}
	return Guard{socket: guardFD, inherited: restart, staged: staged}, nil
}

func (g Guard) Handoff(device tun.Tun) error {
	if g.socket == 0 {
		return nil
	}
	native, ok := device.(*tun.NativeTun)
	if !ok {
		return fmt.Errorf("missing native Flow TUN interface")
	}
	if g.staged {
		native.FlowSetReadGate(func() error { return waitPolicyCommit(g.socket) })
	}
	if g.inherited {
		return nil
	}
	fd := native.FlowFileDescriptor()
	if _, err := tunnelName(fd); err != nil {
		return err
	}
	unix.CloseOnExec(fd)
	if err := sendFrame(g.socket, frameTunnel, unix.UnixRights(fd)); err != nil {
		return err
	}
	// A successful send holds a reference until the host receives the descriptor.
	native.FlowRetainRoutesOnClose()
	return nil
}

func (g Guard) Ready() error {
	if g.socket == 0 {
		return nil
	}
	if g.staged {
		return sendFrame(g.socket, 'S', nil)
	}
	return sendFrame(g.socket, frameReady, nil)
}

func waitPolicyCommit(fd int) error {
	var frame [2]byte
	for {
		n, err := unix.Read(fd, frame[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n == 1 && frame[0] == 'C' {
			return nil
		}
		return fmt.Errorf("Flow policy staging cancelled")
	}
}

func validateControl(fd int) error {
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || kind != unix.SOCK_DGRAM {
		return fmt.Errorf("invalid Flow TUN guard socket")
	}
	peer, err := unix.Getpeername(fd)
	if _, ok := peer.(*unix.SockaddrUnix); err != nil || !ok {
		return fmt.Errorf("invalid Flow TUN guard socket peer")
	}
	return nil
}

func tunnelName(fd int) (string, error) {
	peer, err := unix.Getpeername(fd)
	control, ok := peer.(*unix.SockaddrCtl)
	if err != nil || !ok || control.Unit == 0 {
		return "", fmt.Errorf("invalid Flow TUN guard device")
	}
	var info unix.CtlInfo
	copy(info.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &info); err != nil || info.Id != control.ID {
		return "", fmt.Errorf("unexpected Flow TUN guard device")
	}
	name, err := unix.GetsockoptString(fd, sysProtoCtl, utunOptIfName)
	unit, hasPrefix := strings.CutPrefix(name, "utun")
	index, parseErr := strconv.ParseUint(unit, 10, 32)
	if err != nil || !hasPrefix || parseErr != nil || index+1 != uint64(control.Unit) {
		return "", fmt.Errorf("invalid Flow TUN interface name")
	}
	return name, nil
}

func sendFrame(fd int, opcode byte, rights []byte) error {
	for {
		n, err := unix.SendmsgN(fd, []byte{opcode}, rights, nil, unix.MSG_DONTWAIT)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("send Flow TUN guard frame: %w", err)
		}
		if n != 1 {
			return fmt.Errorf("incomplete Flow TUN guard frame")
		}
		return nil
	}
}
