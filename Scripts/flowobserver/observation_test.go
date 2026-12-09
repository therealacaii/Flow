package route

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestFlowObservationPortCollisionKeepsRouterAvailable(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	o := &flowObserver{options: &option.FlowObservationOptions{
		Port: uint16(listener.Addr().(*net.TCPAddr).Port),
		Key:  base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}}
	router := Router{observation: o}
	if err := router.startFlowObserver(); err != nil || o.server != nil {
		t.Fatalf("occupied diagnostics port affected routing initialization: %v", err)
	}
}

func TestFlowObservationPrivacyAndClose(t *testing.T) {
	o := &flowObserver{options: &option.FlowObservationOptions{}, nonces: map[string]int64{}}
	r := Router{observation: o}
	m := adapter.InboundContext{Network: "tcp", Inbound: "loopback", Destination: M.ParseSocksaddr("PAGE.test:443")}
	sid := strings.Repeat("a", 32)
	command := func(action, nonce string) any {
		t.Helper()
		value, code := o.command("POST", "/flow/"+action, sid, nonce, time.Now(), time.Now().Unix())
		if code != 200 {
			t.Fatalf("command %s returned %d", action, code)
		}
		return value
	}
	if close := r.observeFlow(&m, nil, "first", "routed", nil); close != nil {
		t.Fatal("captured outside a check")
	}
	command("start", "1")
	closePrevious := r.observeFlow(&m, nil, "first", "routed", nil)
	m.Inbound = "xray-uplink"
	if close := r.observeFlow(&m, nil, "second", "routed", nil); close != nil {
		t.Fatal("internal transport collected")
	}
	m.Inbound = "loopback"
	m.Destination = M.ParseSocksaddr("127.0.0.1:8080")
	m.Domain = "shared-cache.test"
	closeCurrent := r.observeFlow(&m, nil, "second", "routed", nil)
	closeCurrent(errors.New("synthetic transport failure"))
	result := command("finish", "2").(flowCapture)
	if len(result.Events) != 2 {
		t.Fatalf("unexpected event count %d", len(result.Events))
	}
	first, second := result.Events[0], result.Events[1]
	if first.Host != "page.test" || first.Outbound != "first" || first.Process != "" || first.Status != "routed" || !first.Default {
		t.Fatal("incorrect first route or owner")
	}
	if second.Host != "" || second.IP != "127.0.0.1" || second.Status != "failed" {
		t.Fatal("incorrect IP route or status")
	}
	if o.result.Events != nil || o.active.Load() {
		t.Fatal("capture retained after finish")
	}
	command("start", "3")
	closePrevious(nil)
	if len(o.result.Events) != 0 {
		t.Fatal("late callback crossed into the next capture")
	}
	command("cancel", "4")
	if flowHost("user:secret@example.test/image?q=x") != "" {
		t.Fatal("accepted content other than a hostname")
	}
}

func TestFlowObservationRequestsAreSignedAndCannotBeReplayed(t *testing.T) {
	o := &flowObserver{secret: []byte("only-for-this-test"), nonces: map[string]int64{}}
	req := httptest.NewRequest(http.MethodGet, "/flow/groups", nil)
	w := httptest.NewRecorder()
	o.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatal("missing authentication accepted")
	}
	stamp := time.Now().Format(time.RFC3339)
	nonce := strings.Repeat("1", 32)
	req.Header.Set("X-Flow-Nonce", nonce)
	req.Header.Set("X-Flow-Time", stamp)
	req.Header.Set("X-Flow-Mac", hex.EncodeToString(flowMac(o.secret, strings.Join([]string{"GET", "/flow/groups", stamp, nonce, ""}, "\n"))))
	w = httptest.NewRecorder()
	o.ServeHTTP(w, req)
	if w.Code != 401 {
		t.Fatal("malformed time accepted")
	}
	stamp = strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set("X-Flow-Time", stamp)
	for _, field := range []string{"X-Flow-Nonce", "X-Flow-Session"} {
		bad := strings.Repeat("Z", 32)
		req.Header.Set(field, bad)
		req.Header.Set("X-Flow-Mac", hex.EncodeToString(flowMac(o.secret, strings.Join([]string{
			"GET", "/flow/groups", stamp, req.Header.Get("X-Flow-Nonce"), req.Header.Get("X-Flow-Session"),
		}, "\n"))))
		w = httptest.NewRecorder()
		o.ServeHTTP(w, req)
		if w.Code != 401 {
			t.Fatalf("noncanonical %s accepted", field)
		}
		req.Header.Del(field)
		req.Header.Set("X-Flow-Nonce", nonce)
	}
	req.Header.Set("X-Flow-Mac", hex.EncodeToString(flowMac(o.secret, strings.Join([]string{"GET", "/flow/groups", stamp, nonce, ""}, "\n"))))
	w = httptest.NewRecorder()
	o.ServeHTTP(w, req)
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) || w.Header().Get("X-Flow-Mac") != hex.EncodeToString(flowMac(o.secret, nonce+"\n"+w.Body.String())) {
		t.Fatal("invalid authenticated response")
	}
	if o.active.Load() || len(o.result.Events) != 0 {
		t.Fatal("reading groups triggered a capture")
	}
	w = httptest.NewRecorder()
	o.ServeHTTP(w, req)
	if w.Code != 409 {
		t.Fatal("replayed request accepted")
	}
}

func TestFlowObservationKeepsSocketOwnerSeparateFromAppAttribution(t *testing.T) {
	o := &flowObserver{options: &option.FlowObservationOptions{}}
	o.active.Store(true)
	r := Router{observation: o}
	m := adapter.InboundContext{Network: "tcp", Inbound: "tun-in", Destination: M.ParseSocksaddr("127.0.0.1:443")}
	for _, test := range []struct {
		actual, other string
		ancestor      bool
		want          string
	}{
		{"/usr/bin/curl", "/Applications/Terminal.app/Contents/MacOS/Terminal", true, "/usr/bin/curl"},
		{"/Applications/Xcode.app/Contents/Developer/usr/bin/python3", "/Applications/Launcher.app/Contents/MacOS/Launcher", true, ""},
		{"/System/Library/Frameworks/WebKit.framework/Networking.xpc/Contents/MacOS/Networking", "", false, ""},
		{"/System/Library/Frameworks/WebKit.framework/Networking.xpc/Contents/MacOS/Networking", "/Applications/Safari.app/Contents/MacOS/Safari", false, "/Applications/Safari.app/Contents/MacOS/Safari"},
		{"/Applications/Chrome.app/Contents/Frameworks/Network.app/Contents/MacOS/Network", "/Applications/Launcher.app/Contents/MacOS/Launcher", true, "/Applications/Chrome.app/Contents/Frameworks/Network.app/Contents/MacOS/Network"},
	} {
		m.ProcessInfo = &adapter.ConnectionOwner{ProcessPath: test.actual, ResponsibleProcessPath: test.other, ResponsibleIsAncestor: test.ancestor}
		r.observeFlow(&m, nil, "direct", "routed", nil)
		e := o.result.Events[len(o.result.Events)-1]
		if e.Executable != test.actual || e.Responsible != test.other || e.Process != test.want {
			t.Errorf("wrong attribution for %s", test.actual)
		}
	}
}
