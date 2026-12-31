//go:build linux

// A synthetic SOCKS5 and fixed VLESS v0 receiver on an isolated Ethernet link.
// It has no dialer: all destinations are answered locally or refused.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/link/fdbased"
	"github.com/sagernet/gvisor/pkg/tcpip/network/arp"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

func check(e any) {
	if e != nil {
		panic(e)
	}
}

func main() {
	tap := len(os.Args) == 2 && os.Args[1] == "--ipv6"
	if len(os.Args) != 1 && !tap {
		panic("usage: uplink [--ipv6]")
	}
	_, err := os.Stat("/.dockerenv")
	check(err)
	ifaces, err := net.Interfaces()
	check(err)
	if len(ifaces) != 1 || ifaces[0].Name != "lo" {
		panic("requires an empty network namespace")
	}
	cert, err := tls.LoadX509KeyPair("test.crt", "test.key")
	check(err)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	check(err)
	ifr, err := unix.NewIfreq("fixture0")
	check(err)
	var listener net.Listener
	if tap {
		listener = listenIPv6(fd, ifr)
	} else {
		listener = listenIPv4(fd, ifr)
	}
	fmt.Println("ready")
	reported := false
	for {
		client, err := listener.Accept()
		check(err)
		if tap && !reported {
			// This is the outer TCP connection, independent of the inner address.
			peer := client.RemoteAddr().(*net.TCPAddr)
			if peer.IP.To4() != nil || !peer.IP.Equal(net.ParseIP("2001:db8:7::1")) {
				panic("unexpected IPv6 uplink peer")
			}
			fmt.Printf("transport ipv6 [%s] -> %s\n", peer.IP, client.LocalAddr())
			reported = true
		}
		go serve(client, &cert, tap)
	}
}

func listenIPv4(fd int, ifr *unix.Ifreq) net.Listener {
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	check(unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr))
	ep, err := fdbased.New(&fdbased.Options{FDs: []int{fd}, MTU: 1500, ProcessorsPerChannel: 1,
		EthernetHeader: true, Address: tcpip.LinkAddress("\x02\x00\x00\x07\x00\x02")})
	check(err)
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{arp.NewProtocol, ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	address := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	check(s.CreateNIC(1, observedTAP{LinkEndpoint: ep, transport: address}))
	check(s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: address.WithPrefix()}, stack.AddressProperties{}))
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	listener, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: 1, Addr: address, Port: 14443}, ipv4.ProtocolNumber)
	check(err)
	return listener
}

var uplink6 = tcpip.AddrFromSlice(net.ParseIP("2001:db8:7::2"))

func listenIPv6(fd int, ifr *unix.Ifreq) net.Listener {
	ifr.SetUint16(unix.IFF_TAP | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	check(unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr))
	// Ethernet framing enables gVisor neighbour resolution. The host owns
	// the other MAC and adds 2001:db8:7::1/64 after reading "ready".
	ep, err := fdbased.New(&fdbased.Options{
		FDs: []int{fd}, MTU: 1500, ProcessorsPerChannel: 1,
		EthernetHeader: true, Address: tcpip.LinkAddress("\x02\x00\x00\x07\x00\x02"),
	})
	check(err)
	// Zero DAD transmits make our static address usable before the host
	// brings the TAP up. Neighbour solicitations and replies remain enabled.
	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv6.NewProtocolWithOptions(ipv6.Options{AutoGenLinkLocal: true}),
		},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	check(s.CreateNIC(1, observedTAP{LinkEndpoint: ep, transport: uplink6}))
	check(s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: uplink6, PrefixLen: 64},
	}, stack.AddressProperties{}))
	check(s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(net.ParseIP("2001:db8:7::fe")), PrefixLen: 64},
	}, stack.AddressProperties{}))
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv6EmptySubnet, NIC: 1}})
	listener, err := gonet.ListenTCP(s, tcpip.FullAddress{NIC: 1, Addr: uplink6, Port: 14443}, ipv6.ProtocolNumber)
	check(err)
	return listener
}

// Inspect the host's packets before gVisor discards traffic to other IPs
// or closed ports. Do not send probes or consume frames needed for NDP.
type observedTAP struct {
	stack.LinkEndpoint
	transport tcpip.Address
}

func (ep observedTAP) Attach(d stack.NetworkDispatcher) {
	if d != nil {
		d = &tapReceiver{NetworkDispatcher: d, transport: ep.transport}
	}
	ep.LinkEndpoint.Attach(d)
}

type tapReceiver struct {
	stack.NetworkDispatcher
	transport tcpip.Address
	records   atomic.Uint32
}

// Record plain TCP and UDP at the independent end, including any unsolicited
// link-local traffic emitted by the OS *before* a connection was requested.
// Retain the monotonic receive time to distinguish the protected interval.
func (r *tapReceiver) observe(dst tcpip.Address, protocol tcpip.TransportProtocolNumber, port uint16) {
	if protocol != header.TCPProtocolNumber && protocol != header.UDPProtocolNumber {
		return // This test does not classify link control messages.
	}
	if protocol == header.TCPProtocolNumber && dst == r.transport && port == 14443 {
		return
	}
	var ts unix.Timespec
	check(unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts))
	n := r.records.Add(1)
	if n <= 32 {
		fmt.Printf("direct %d %s %d %d\n", ts.Nano(), dst, protocol, port)
	} else if n == 33 {
		fmt.Println("unexpected observer overflow")
	}
	if protocol == header.UDPProtocolNumber && (port == 49001 || port == 49003) {
		ack := fmt.Sprintf("/run/flow-check/received-%d", port)
		f, err := os.OpenFile(ack, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			f.Close()
		}
	}
}

func (r *tapReceiver) DeliverNetworkPacket(proto tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	switch proto {
	case ipv4.ProtocolNumber:
		if b, ok := pkt.Data().PullUp(header.IPv4MinimumSize); ok {
			ip := header.IPv4(b)
			h := int(ip.HeaderLength())
			if b, ok := pkt.Data().PullUp(h + 4); h >= header.IPv4MinimumSize && ok {
				ip = header.IPv4(b)
				r.observe(ip.DestinationAddress(), tcpip.TransportProtocolNumber(ip.Protocol()), binary.BigEndian.Uint16(b[h+2:]))
			}
		}
	case ipv6.ProtocolNumber:
		if b, ok := pkt.Data().PullUp(header.IPv6MinimumSize + 4); ok {
			ip := header.IPv6(b)
			r.observe(ip.DestinationAddress(), tcpip.TransportProtocolNumber(ip.NextHeader()), binary.BigEndian.Uint16(b[header.IPv6MinimumSize+2:]))
		}
	}
	r.NetworkDispatcher.DeliverNetworkPacket(proto, pkt)
}

func serve(c net.Conn, cert *tls.Certificate, tap bool) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil
		}
		return b
	}
	first := read(1)
	if first == nil {
		return
	}
	if first[0] == 0 {
		managed(c, cert)
		return
	}
	if first[0] != 5 || string(read(2)) != "\x01\x00" {
		return
	}
	c.Write([]byte{5, 0})
	header := read(4)
	if len(header) != 4 || header[0] != 5 || header[1] != 1 {
		return
	}
	var dst string
	switch header[3] {
	case 1:
		dst = net.IP(read(4)).String()
	case 4:
		dst = net.IP(read(16)).String()
	case 3:
		n := read(1)
		if len(n) != 1 {
			return
		}
		dst = string(read(int(n[0])))
	}
	port := read(2)
	if len(port) != 2 {
		return
	}
	p := binary.BigEndian.Uint16(port)
	if dst == "198.51.100.43" || dst == "blocked-probe.example.com" || p == 14445 || (tap && dst == "2001:db8::43") {
		fmt.Println("unexpected blocked destination")
		c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if (dst != "198.51.100.42" && dst != "2001:db8::42" && dst != "1.1.1.1" &&
		dst != "flow-probe.example.com" && dst != "slow-probe.example.com") || (p != 443 && p != 14444) {
		if tap {
			fmt.Println("unexpected SOCKS destination")
		}
		c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	fmt.Println("upstream", dst, p)
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	if p == 14444 {
		io.Copy(c, c)
		return
	}
	serveTLS(c, cert, dst, tap)
}

// Version 0 was consumed by serve. Accept only the fixture UUID, no addons,
// no multiplexing, and a single numeric destination for the whole connection.
func managed(c net.Conn, cert *tls.Certificate) {
	const id = "\x11\x11\x11\x11\x22\x22\x43\x33\x84\x44\x55\x55\x55\x55\x55\x55"
	var h [18]byte
	if _, err := io.ReadFull(c, h[:]); err != nil || string(h[:16]) != id || h[16] != 0 {
		fmt.Println("unexpected VLESS header")
		return
	}
	var network string
	switch h[17] {
	case 1:
		network = "TCP"
	case 2:
		network = "UDP"
	default:
		fmt.Println("unexpected VLESS command")
		return
	}
	var target [3]byte
	if _, err := io.ReadFull(c, target[:]); err != nil || (target[2] != 1 && target[2] != 3) {
		fmt.Println("unexpected VLESS address")
		return
	}
	port := binary.BigEndian.Uint16(target[:2])
	size := 4
	if target[2] == 3 {
		size = 16
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(c, raw); err != nil {
		fmt.Println("unexpected VLESS address")
		return
	}
	addr, _ := netip.AddrFromSlice(raw)
	dst := addr.String() // Keep IPv4-mapped IPv6 distinct from allowed IPv4.
	echoHost := dst == "198.51.100.42" || dst == "2001:db8::42"
	echo := echoHost && port == 14444
	if !echo && !(network == "TCP" && port == 443 && (echoHost || dst == "1.1.1.1")) {
		fmt.Println("unexpected blocked destination")
		return
	}
	fmt.Println("managed", network, dst, port)
	if network == "UDP" {
		managedUDP(c)
		return
	}
	if _, err := c.Write([]byte{0, 0}); err != nil {
		return
	}
	if !echo {
		serveTLS(c, cert, dst, true)
		return
	}
	// The saturation test keeps 96 acknowledged transports open before
	// changing the network. The receiver must not retire them first.
	c.SetDeadline(time.Now().Add(140 * time.Second))
	var buf [16384]byte
	for {
		n, err := c.Read(buf[:])
		if n > 0 {
			fmt.Println("managed echo TCP", n)
			if _, e := c.Write(buf[:n]); e != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// Native VLESS UDP only. Never acknowledge or reflect a partial first frame.
func managedUDP(c net.Conn) {
	const maxPackets, maxPayload = 64, 4096
	var frame [2 + maxPayload]byte
	for count := 0; ; count++ {
		n, err := io.ReadFull(c, frame[:2])
		if n == 0 && err != nil {
			return // EOF or idle deadline between datagrams.
		}
		size := int(binary.BigEndian.Uint16(frame[:2]))
		if err != nil || count >= maxPackets || size == 0 || size > maxPayload {
			fmt.Println("unexpected UDP frame")
			return
		}
		if _, err := io.ReadFull(c, frame[2:2+size]); err != nil {
			fmt.Println("unexpected truncated UDP payload")
			return
		}
		if count == 0 {
			if _, err := c.Write([]byte{0, 0}); err != nil {
				return
			}
		}
		fmt.Println("managed echo UDP", size)
		if _, err := c.Write(frame[:2+size]); err != nil {
			return
		}
	}
}

func serveTLS(c net.Conn, cert *tls.Certificate, dst string, checkSNI bool) {
	config := &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
	if checkSNI {
		// A client can request an allowed IP while sending a blocked SNI.
		// Observe the ClientHello even if certificate validation later fails.
		config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName == "blocked-probe.example.com" {
				fmt.Println("unexpected blocked destination")
				return nil, fmt.Errorf("blocked fixture SNI")
			}
			return nil, nil
		}
	}
	if dst == "1.1.1.1" {
		config.NextProtos = []string{"h2", "http/1.1"}
	}
	secure := tls.Server(c, config)
	defer secure.Close()
	if err := secure.Handshake(); err != nil {
		return
	}
	if dst == "1.1.1.1" && secure.ConnectionState().NegotiatedProtocol == "h2" {
		srv := http2.Server{}
		srv.ServeConn(secure, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(answer(r))
		})})
		return
	}
	request := bufio.NewReader(secure)
	r, err := http.ReadRequest(request)
	if err != nil {
		return
	}
	defer r.Body.Close()
	if dst == "1.1.1.1" {
		body := answer(r)
		fmt.Fprintf(secure, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
		secure.Write(body)
		return
	}
	if r.Host == "slow-probe.example.com" {
		// The driver starts a faster, failing diagnosis while this one is
		// still in flight. Never follow a file supplied by the test client.
		f, err := os.OpenFile("/run/flow-check/slow", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return
		}
		f.Close()
		time.Sleep(4 * time.Second)
	}
	fmt.Fprint(secure, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func answer(r *http.Request) []byte {
	data, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if r.Method == "GET" {
		data, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	}
	var req dnsmessage.Message
	if err != nil || req.Unpack(data) != nil || len(req.Questions) != 1 {
		return nil
	}
	q := req.Questions[0]
	if q.Name.String() == "direct-blocked.example.com." {
		fmt.Println("unexpected redirected DNS query")
	}
	response := dnsmessage.Message{Header: dnsmessage.Header{
		ID: req.ID, Response: true, RecursionDesired: req.RecursionDesired, RecursionAvailable: true,
	}, Questions: req.Questions}
	if (q.Name.String() == "flow-probe.example.com." || q.Name.String() == "blocked-probe.example.com." ||
		q.Name.String() == "slow-probe.example.com.") && q.Type == dnsmessage.TypeA {
		fmt.Println("DoH fixture query")
		last := byte(42)
		if q.Name.String() == "blocked-probe.example.com." {
			last = 43
		}
		response.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 3},
			Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 100, last}},
		}}
	}
	buf, _ := response.Pack()
	return buf
}
