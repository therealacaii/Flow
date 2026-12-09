package flowtun

import (
	"testing"

	"github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

func TestFlowGuardWireKeepsTheTransferredDescriptor(t *testing.T) {
	control, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(control[0]); unix.Close(control[1]) })
	if err := validateControl(control[0]); err != nil {
		t.Fatal(err)
	}
	pipe := make([]int, 2)
	if err := unix.Pipe(pipe); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(pipe[1]) })
	if err := sendFrame(control[0], frameTunnel, unix.UnixRights(pipe[0])); err != nil {
		unix.Close(pipe[0])
		t.Fatal(err)
	}
	unix.Close(pipe[0])
	if err := (Guard{socket: control[0]}).Ready(); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := unix.Recvmsg(control[1], data[:], oob, unix.MSG_DONTWAIT)
	if err != nil || n != 1 || data[0] != frameTunnel || flags&unix.MSG_CTRUNC != 0 {
		t.Fatalf("descriptor frame: n=%d opcode=%q flags=%x error=%v", n, data[0], flags, err)
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil || len(messages) != 1 {
		t.Fatalf("descriptor messages: %d, error=%v", len(messages), err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	for _, fd := range fds {
		t.Cleanup(func() { unix.Close(fd) })
	}
	if err != nil || len(fds) != 1 {
		t.Fatalf("received descriptors: %d, error=%v", len(fds), err)
	}
	if _, err := unix.Write(pipe[1], []byte{'x'}); err != nil {
		t.Fatal(err)
	}
	if n, err := unix.Read(fds[0], data[:]); err != nil || n != 1 || data[0] != 'x' {
		t.Fatalf("transferred descriptor: n=%d payload=%q error=%v", n, data[0], err)
	}
	n, oobn, _, _, err = unix.Recvmsg(control[1], data[:], oob, unix.MSG_DONTWAIT)
	if err != nil || n != 1 || data[0] != frameReady || oobn != 0 {
		t.Fatalf("ready frame: n=%d opcode=%q rights bytes=%d error=%v", n, data[0], oobn, err)
	}
}

func TestFlowGuardRejectsUnexpectedDescriptors(t *testing.T) {
	control, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(control[0])
	defer unix.Close(control[1])
	if err := validateControl(control[0]); err == nil {
		t.Fatal("accepted a stream socket as the guard channel")
	}
	if _, err := tunnelName(control[0]); err == nil {
		t.Fatal("accepted a Unix socket as an utun descriptor")
	}
	t.Setenv(guardFDEnv, "8")
	if _, err := Prepare(&tun.Options{AutoRoute: true}, true); err == nil {
		t.Fatal("accepted an unexpected guard descriptor number")
	}
}

func TestFlowCandidateReadGateRequiresExplicitCommit(t *testing.T) {
	for _, test := range []struct {
		command byte
		wantOK  bool
	}{{'A', false}, {'C', true}, {'R', false}} {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() { result <- waitPolicyCommit(pair[1]) }()
		select {
		case <-result:
			t.Fatal("candidate consumed TUN traffic before commit")
		default:
		}
		if err = sendFrame(pair[0], test.command, nil); err != nil {
			t.Fatal(err)
		}
		err = <-result
		unix.Close(pair[0])
		unix.Close(pair[1])
		if (err == nil) != test.wantOK {
			t.Fatalf("unexpected result for %q: %v", test.command, err)
		}
	}
}
