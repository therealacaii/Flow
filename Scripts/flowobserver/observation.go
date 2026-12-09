// Compiled into the pinned sing-box router. This loopback API cannot change
// routes, read configurations, proxy requests, or open arbitrary destinations.
package route

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/flowgroup"
	"github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
)

type flowEvent struct {
	ID          string `json:"id"`
	Host        string `json:"host,omitempty"`
	IP          string `json:"ip,omitempty"`
	Process     string `json:"processPath,omitempty"`
	Executable  string `json:"executablePath,omitempty"`
	Responsible string `json:"responsiblePath,omitempty"`
	Network     string `json:"network"`
	Port        uint16 `json:"port"`
	Outbound    string `json:"outbound,omitempty"`
	RuleID      string `json:"ruleID,omitempty"`
	Default     bool   `json:"usedDefault"`
	Status      string `json:"status"`
}

type flowCapture struct {
	Events   []flowEvent `json:"events"`
	Dropped  int         `json:"dropped"`
	TimedOut bool        `json:"timedOut"`
}
type flowObserver struct {
	options    *option.FlowObservationOptions
	secret     []byte
	server     *http.Server
	mu         sync.Mutex
	active     atomic.Bool
	sid        string
	generation uint64
	timer      *time.Timer
	result     flowCapture
	nonces     map[string]int64
}

func (r *Router) startFlowObserver() error {
	o := r.observation
	if o == nil {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(o.options.Key)
	if err != nil || len(key) != 32 || o.options.Port < 1024 || len(o.options.Rules) != len(r.rules) {
		return errors.New("invalid Flow observation options")
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(o.options.Port))))
	if errors.Is(err, syscall.EADDRINUSE) {
		// The diagnostic endpoint is optional. Losing its ephemeral port
		// must leave routing available, and the client still verifies replies.
		return nil
	}
	if err != nil {
		return err
	}
	o.secret = key
	o.nonces = make(map[string]int64)
	o.server = &http.Server{Handler: o, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096}
	go func() { _ = o.server.Serve(listener) }()
	return nil
}
func (o *flowObserver) close() error {
	if o == nil || o.server == nil {
		return nil
	}
	err := o.server.Close()
	o.mu.Lock()
	defer o.mu.Unlock()
	o.clear()
	return err
}
func (o *flowObserver) clear() {
	o.active.Store(false)
	o.generation++
	if o.timer != nil {
		o.timer.Stop()
		o.timer = nil
	}
	o.sid = ""
	o.result = flowCapture{}
}
func flowMac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(text))
	return h.Sum(nil)
}
func flowObservationID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (o *flowObserver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	nonce := req.Header.Get("X-Flow-Nonce")
	stamp := req.Header.Get("X-Flow-Time")
	sid := req.Header.Get("X-Flow-Session")
	when, e := strconv.ParseInt(stamp, 10, 64)
	auth, e2 := hex.DecodeString(req.Header.Get("X-Flow-Mac"))
	now := time.Now()
	message := strings.Join([]string{req.Method, req.URL.Path, stamp, nonce, sid}, "\n")
	if e != nil || e2 != nil || when < now.Unix()-15 || when > now.Unix()+15 ||
		!flowObservationID(nonce) || (sid != "" && !flowObservationID(sid)) ||
		!hmac.Equal(auth, flowMac(o.secret, message)) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	response, code := o.command(req.Method, req.URL.Path, sid, nonce, now, when)
	if code != http.StatusOK {
		http.Error(w, http.StatusText(code), code)
		return
	}
	body, err := json.Marshal(response)
	if err != nil {
		http.Error(w, "encoding failed", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Flow-Mac", hex.EncodeToString(flowMac(o.secret, nonce+"\n"+string(body))))
	w.Write(body)
}

func (o *flowObserver) command(method, path, sid, nonce string, now time.Time, when int64) (any, int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for n, expire := range o.nonces {
		if expire < now.Unix() {
			delete(o.nonces, n)
		}
	}
	if _, exists := o.nonces[nonce]; exists || len(o.nonces) > 1024 {
		return nil, 409
	}
	o.nonces[nonce] = when + 16
	var response any = struct{}{}
	switch {
	case method == "GET" && path == "/flow/groups":
		response = flowgroup.Snapshot()
	case method == "POST" && path == "/flow/start":
		if len(sid) != 32 || o.active.Load() {
			return nil, 409
		}
		o.clear()
		o.sid = sid
		o.result.Events = make([]flowEvent, 0)
		generation := o.generation
		o.active.Store(true)
		o.timer = time.AfterFunc(120*time.Second, func() {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.generation == generation {
				o.active.Store(false)
				o.result.TimedOut = true
				o.timer = time.AfterFunc(90*time.Second, func() {
					o.mu.Lock()
					defer o.mu.Unlock()
					if o.generation == generation {
						o.clear()
					}
				})
			}
		})
	case method == "POST" && (path == "/flow/finish" || path == "/flow/cancel"):
		if o.sid == "" || o.sid != sid {
			return nil, 410
		}
		if path == "/flow/finish" {
			response = o.result
		}
		o.clear()
	default:
		return nil, 404
	}
	return response, 200
}

func flowHost(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" || len(name) > 253 {
		return ""
	}
	for _, s := range strings.Split(name, ".") {
		if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return ""
		}
		for _, v := range s {
			if !(v >= 'a' && v <= 'z' || v >= '0' && v <= '9' || v == '-') {
				return ""
			}
		}
	}
	return name
}

func attributableExecutable(path string) bool {
	_, tail, bundled := strings.Cut(path, ".app/Contents/")
	if !bundled {
		return !strings.Contains(path, ".xpc/Contents/")
	}
	// Nested helpers and extensions physically belong to their containing bundle.
	return strings.HasPrefix(tail, "MacOS/") || strings.HasPrefix(tail, "XPCServices/") ||
		strings.HasPrefix(tail, "PlugIns/") || (strings.HasPrefix(tail, "Frameworks/") &&
		(strings.Contains(tail, ".app/Contents/MacOS/") || strings.Contains(tail, ".xpc/Contents/MacOS/")))
}

func flowProcessPath(p string) string {
	if strings.HasPrefix(p, "/") && len(p) <= 1024 && utf8.ValidString(p) && strings.IndexFunc(p, unicode.IsControl) < 0 {
		return p
	}
	return ""
}

// A close callback retains indices only. Closing the result releases all
// collected hostnames, even if an original TCP stream is still alive.
func (r *Router) observeFlow(m *adapter.InboundContext, rule adapter.Rule, outbound string, status string, onClose N.CloseHandlerFunc) N.CloseHandlerFunc {
	o := r.observation
	if o == nil || !o.active.Load() || (m.Network != N.NetworkTCP && m.Network != N.NetworkUDP) || (m.Inbound != "tun-in" && m.Inbound != "loopback") {
		return onClose
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.active.Load() {
		return onClose
	}
	if len(o.result.Events) >= 512 {
		o.result.Dropped++
		return onClose
	}
	d := m.Destination
	if m.RouteOriginalDestination.IsValid() {
		d = m.RouteOriginalDestination
	}
	e := flowEvent{Network: m.Network, Port: d.Port, Host: flowHost(d.Fqdn), Outbound: outbound, Default: rule == nil && outbound != "", Status: status}
	// The shared reverse-DNS cache cannot attest which host this client requested.
	if e.Host == "" && m.FlowSniffedHost {
		e.Host = flowHost(m.Domain)
	}
	if d.Addr.IsValid() {
		e.IP = d.Addr.String()
	}
	if ip, err := netip.ParseAddr(e.Host); err == nil {
		e.IP = ip.String()
		e.Host = ""
	}
	if owner := m.ProcessInfo; owner != nil {
		e.Executable = flowProcessPath(owner.ProcessPath)
		e.Responsible = flowProcessPath(owner.ResponsibleProcessPath)
		if e.Responsible != "" && !owner.ResponsibleIsAncestor {
			e.Process = e.Responsible
		} else if attributableExecutable(e.Executable) {
			// A generic ancestor or a tool in a development SDK is not proof
			// of which foreground application originated a request.
			e.Process = e.Executable
		}
	}
	if rule != nil {
		for i, match := range r.rules {
			if rule == match {
				e.RuleID = o.options.Rules[i]
				break
			}
		}
	}
	idx := len(o.result.Events)
	var random [8]byte
	rand.Read(random[:])
	e.ID = fmt.Sprintf("%x-%d", random, idx)
	o.result.Events = append(o.result.Events, e)
	if status != "routed" {
		return onClose
	}
	generation := o.generation
	return N.AppendClose(onClose, func(err error) {
		o.mu.Lock()
		defer o.mu.Unlock()
		if o.generation != generation || !o.active.Load() {
			return
		}
		status := "closed"
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			status = "failed"
		}
		o.result.Events[idx].Status = status
	})
}

type flowCloseObserver struct{ closed N.CloseHandlerFunc }

func (flowCloseObserver) AttachFlow(tun.FlowHandle) {}
func (flowCloseObserver) CountForward(int)          {}
func (flowCloseObserver) CountReverse(int)          {}
func (flowCloseObserver) FlowEstablished()          {}
func (o flowCloseObserver) CloseFlow(reason tun.FlowCloseReason) {
	if reason == tun.FlowCloseFinished {
		o.closed(nil)
	} else {
		o.closed(errors.New("flow interrupted"))
	}
}
