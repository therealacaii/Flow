package flowgate

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func answer(t *testing.T, c net.Conn, direction byte, size, n uint32) {
	t.Helper()
	var frame [13]byte
	_, err := io.ReadFull(c, frame[:])
	if err != nil || frame[0] != direction || binary.BigEndian.Uint32(frame[1:]) != size {
		t.Errorf("bad admission request: %v, %v", err, frame)
		c.Close()
		return
	}
	var reply [12]byte
	copy(reply[:8], frame[5:])
	binary.BigEndian.PutUint32(reply[8:], n)
	if _, err := c.Write(reply[:]); err != nil {
		t.Error(err)
	}
}

func TestPartialAdmissionDoesNotLoseTheSniffedPrefix(t *testing.T) {
	parent, child := net.Pipe()
	defer parent.Close()
	app, inbound := net.Pipe()
	defer app.Close()
	s := &stream{Conn: inbound, gate: &gate{conn: child}}
	if err := s.gate.attach(inbound); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := app.Write([]byte("abcdef")); err != nil {
			t.Error(err)
		}
		answer(t, parent, upload, 6, 2)
		answer(t, parent, upload, 1, retry)
		answer(t, parent, upload, 1, 1)
		answer(t, parent, upload, 3, 3)
		answer(t, parent, download, 6, 2)
		var b [2]byte
		if _, err := io.ReadFull(app, b[:]); err != nil || string(b[:]) != "xy" {
			t.Error("download prefix")
		}
		answer(t, parent, download, 4, 0)
	}()
	b := make([]byte, 12)
	for _, step := range []struct {
		size int
		want string
	}{{12, "ab"}, {1, "c"}, {8, "def"}} {
		n, err := s.Read(b[:step.size])
		if err != nil || string(b[:n]) != step.want {
			t.Fatalf("read returned %d, %v", n, err)
		}
	}
	n, err := s.Write([]byte("xyz123"))
	if n != 2 || !errors.Is(err, denied) {
		t.Fatalf("partial download returned %d, %v", n, err)
	}
	<-done
}

func TestInvalidOrAmbiguousGrantIsTerminal(t *testing.T) {
	for _, test := range []struct {
		udp bool
		n   uint32
	}{{true, 2}, {true, retry}, {false, 6}} {
		parent, child := net.Pipe()
		g := gate{conn: child}
		if err := g.attach(nil); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			answer(t, parent, upload, 5, test.n)
		}()
		_, err := g.grant(upload, 5, test.udp)
		if !errors.Is(err, denied) {
			t.Error("accepted a malformed permission")
		}
		<-done
		if _, err := parent.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Error("did not close the gate")
		}
		parent.Close()
	}
	parent, child := net.Pipe()
	g := gate{conn: child}
	if err := g.attach(nil); err != nil {
		t.Fatal(err)
	}
	go func() {
		io.ReadFull(parent, make([]byte, 13))
		parent.Write([]byte{0, 0})
		parent.Close()
	}()
	if _, err := g.grant(download, 6, false); !errors.Is(err, denied) {
		t.Error("a truncated reply cannot grant or retry")
	}
}

func TestRetiringAnIdleGenerationClosesTheApp(t *testing.T) {
	parent, child := net.Pipe()
	app, inbound := net.Pipe()
	defer app.Close()
	g := gate{conn: child}
	if err := g.attach(inbound); err != nil {
		t.Fatal(err)
	}
	app.SetReadDeadline(time.Now().Add(time.Second))
	parent.Close()
	if n, err := app.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("idle flow survived controller retirement: n=%d err=%v", n, err)
	}
}

func TestUnsolicitedOrReplayedCreditClosesTheGate(t *testing.T) {
	for _, replay := range []bool{false, true} {
		parent, child := net.Pipe()
		g := gate{conn: child}
		if err := g.attach(nil); err != nil {
			t.Fatal(err)
		}
		parent.SetDeadline(time.Now().Add(2 * time.Second))
		if replay {
			go answer(t, parent, upload, 3, 3)
			if n, err := g.grant(upload, 3, false); err != nil || n != 3 {
				t.Fatal("first response not accepted")
			}
		}
		var reply [12]byte
		binary.BigEndian.PutUint64(reply[:8], 1)
		binary.BigEndian.PutUint32(reply[8:], 3)
		if _, err := parent.Write(reply[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := parent.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("unsolicited response did not close idle connection")
		}
		if n, err := g.grant(download, 3, false); n != 0 || !errors.Is(err, denied) {
			t.Fatal("reused a previous admission")
		}
		parent.Close()
	}
}

func TestLostReplyNeverReleasesOrRetriesThePayload(t *testing.T) {
	parent, child := net.Pipe()
	app, inbound := net.Pipe()
	defer app.Close()
	g := gate{conn: child}
	if err := g.attach(inbound); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var request [13]byte
		if _, err := io.ReadFull(parent, request[:]); err != nil || request[0] != download ||
			binary.BigEndian.Uint32(request[1:]) != 6 {
			t.Error("missing reservation")
		}
		// Commit happened; the acknowledgment was lost.
		parent.Close()
	}()
	s := &stream{Conn: inbound, gate: &g}
	if n, err := s.Write([]byte("abcdef")); n != 0 || !errors.Is(err, denied) {
		t.Error("unconfirmed download")
	}
	<-done
	if n, err := app.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Error("unconfirmed bytes at the app")
	}
}
