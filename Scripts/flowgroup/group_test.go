package flowgroup

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

type testOutbound struct {
	adapter.Outbound
	address    string
	udpAddress string
	delay      time.Duration
	down       atomic.Bool
}

func (o *testOutbound) Network() []string { return []string{"tcp", "udp"} }

func (o *testOutbound) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	if o.down.Load() {
		return nil, fmt.Errorf("offline")
	}
	if o.delay > 0 {
		time.Sleep(o.delay)
	}
	address := o.address
	if network == "udp" {
		address = o.udpAddress
		if address == "" {
			return nil, fmt.Errorf("no datagrams")
		}
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func verifyExit(t *testing.T, g *Group, want string) {
	t.Helper()
	conn, err := g.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.test:80"))
	if want == pause {
		if err == nil {
			conn.Close()
			t.Fatal("all members down allowed a connection")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != want {
		t.Fatalf("expected %s, got %q (%v)", want, body, err)
	}
}

func TestFlowGroupHealthAndRealTraffic(t *testing.T) {
	for _, mode := range []string{"ordered", "fastest"} {
		t.Run(mode, func(t *testing.T) {
			g := &Group{ctx: context.Background(), opts: Options{Mode: mode, Members: []string{"A", "B"}}, endpoints: map[string]adapter.Outbound{}, tcp: starting(), udp: starting()}
			for _, name := range []string{"A", "B", "direct"} {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { io.WriteString(w, name) }))
				t.Cleanup(server.Close)
				g.endpoints[name] = &testOutbound{address: server.Listener.Addr().String()}
			}
			blocked := &testOutbound{}
			blocked.down.Store(true)
			g.endpoints[pause] = blocked
			a, b := g.endpoints["A"].(*testOutbound), g.endpoints["B"].(*testOutbound)
			b.delay = 100 * time.Millisecond
			probe := func() { g.update("http://health.test/", M.ParseSocksaddr("127.0.0.1:53")) }
			probe()
			verifyExit(t, g, "A")
			if mode == "fastest" {
				a.delay, b.delay = 110*time.Millisecond, 0
				probe()
				probe()
				verifyExit(t, g, "B")
				if g.tcp.reason != "faster" {
					t.Fatal(g.tcp.selected, g.tcp.reason)
				}
				a.delay, b.delay = 0, 100*time.Millisecond
				probe()
				probe()
				verifyExit(t, g, "A")
			}
			a.down.Store(true)
			probe()
			if g.tcp.selected != "A" {
				t.Fatal("one miss changed server")
			}
			probe()
			verifyExit(t, g, "B")
			if g.tcp.reason != "failover" {
				t.Fatal(g.tcp.selected, g.tcp.reason)
			}
			b.down.Store(true)
			probe()
			probe()
			verifyExit(t, g, pause)
			if g.tcp.reason != "unavailable" {
				t.Fatal(g.tcp.selected, g.tcp.reason)
			}
			g.opts.Direct = true
			probe()
			verifyExit(t, g, "direct")
			a.down.Store(false)
			probe()
			verifyExit(t, g, "A")
			if g.tcp.reason != "recovered" {
				t.Fatal(g.tcp.selected, g.tcp.reason)
			}
		})
	}
}

// Represent two local relay outbounds that both advertise UDP, one with an HTTP
// upstream behind it. The imported capabilities must survive the relay wrapper.
func TestHTTPPrimaryUsesSOCKSForDatagrams(t *testing.T) {
	tcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "http") }))
	defer tcp.Close()
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		var buf [512]byte
		for {
			n, from, e := echo.ReadFrom(buf[:])
			if e != nil {
				return
			}
			if n >= 3 {
				buf[2] |= 0x80
			}
			_, _ = echo.WriteTo(buf[:n], from)
		}
	}()
	a := &testOutbound{address: tcp.Listener.Addr().String(), udpAddress: echo.LocalAddr().String()}
	b := &testOutbound{address: tcp.Listener.Addr().String(), udpAddress: echo.LocalAddr().String()}
	stop := &testOutbound{}
	stop.down.Store(true)
	g := Group{ctx: context.Background(), opts: Options{Mode: "ordered", Members: []string{"http", "socks"}, Networks: map[string][]string{"http": {"tcp"}}},
		endpoints: map[string]adapter.Outbound{"http": a, "socks": b, pause: stop, "direct": a}, tcp: starting(), udp: starting()}
	probe := func() { g.update(tcp.URL, M.ParseSocksaddr("127.0.0.1:53")) }
	probe()
	if g.Selected("tcp") != a || g.Selected("udp") != b {
		t.Fatal("UDP did not select the compatible standby")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := udpCheck(ctx, M.ParseSocksaddr("127.0.0.1:53"), &g); err != nil {
		t.Fatal(err)
	}
	b.down.Store(true)
	probe()
	probe()
	if g.Selected("udp") != stop || g.Selected("tcp") != a {
		t.Fatal("UDP must pause without affecting TCP")
	}
	g.opts.Direct = true
	probe()
	if g.udp.selected != "direct" {
		t.Fatal("explicit UDP direct fallback unavailable")
	}
}
