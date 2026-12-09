package flowonlink

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestFlowSolicitationUsesTheTargetMulticastGroup(t *testing.T) {
	target := netip.MustParseAddr("fd98:76::12:3456")
	mac := []byte{2, 1, 2, 3, 4, 5}
	packet, group := solicitationBody(target, mac)
	if packet[0] != 135 || !bytes.Equal(packet[8:24], target.AsSlice()) ||
		!bytes.Equal(packet[24:], []byte{1, 1, 2, 1, 2, 3, 4, 5}) ||
		netip.AddrFrom16(group) != netip.MustParseAddr("ff02::1:ff12:3456") {
		t.Fatalf("unexpected solicitation for %v", target)
	}
}

func TestFlowRequiresSolicitedMatchingLinkLocalAdvertisement(t *testing.T) {
	target := netip.MustParseAddr("fd98:76::12:3456")
	hop := netip.MustParseAddr("fe80::60")
	valid := make([]byte, 32)
	valid[0], valid[4] = 136, 0x40
	copy(valid[8:24], target.AsSlice())
	copy(valid[24:], []byte{2, 1, 2, 1, 2, 3, 4, 5})

	for _, test := range []struct {
		name      string
		sender    netip.Addr
		mutate    func([]byte) []byte
		wantValid bool
	}{
		{"solicited", hop, func(b []byte) []byte { return b }, true},
		{"wrong destination", hop, func(b []byte) []byte { b[23] ^= 1; return b }, false},
		{"unsolicited", hop, func(b []byte) []byte { b[4] = 0; return b }, false},
		{"missing option", hop, func(b []byte) []byte { b[24] = 1; return b }, false},
		{"zero-length option", hop, func(b []byte) []byte { b[25] = 0; return b }, false},
		{"malformed option", hop, func(b []byte) []byte { b[25] = 2; return b }, false},
		{"multicast hardware address", hop, func(b []byte) []byte { b[26] |= 1; return b }, false},
		{"duplicate target options", hop, func(b []byte) []byte { return append(b, b[24:]...) }, false},
		{"unscoped sender", target, func(b []byte) []byte { return b }, false},
		{"other global sender", target.Next(), func(b []byte) []byte { return b }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			found, ok := advertisement(test.mutate(bytes.Clone(valid)), test.sender, target)
			if ok != test.wantValid || ok && (found.linkLocal != hop || found.mac != ([6]byte{2, 1, 2, 3, 4, 5})) {
				t.Fatalf("unexpected validation: %v, %v", found, ok)
			}
		})
	}
}

func TestFlowPeerProbesShareAndLimitInFlightWork(t *testing.T) {
	cache := newPeerCache()
	base := netip.MustParseAddr("fd98:76::1")
	key := peerKey{target: base, interfaceIndex: 6}
	now := time.Now()
	first, lead := cache.begin(key, now)
	if first == nil || !lead {
		t.Fatal("first lookup should start")
	}
	second, lead := cache.begin(key, now)
	if first != second || lead {
		t.Fatal("lookups for the same target and interface should share work")
	}
	for i := 1; i < maxConcurrentProbes; i++ {
		lookup, lead := cache.begin(peerKey{target: base, interfaceIndex: 6 + i}, now)
		if lookup == nil || !lead {
			t.Fatal("available slot should start")
		}
	}
	extraKey := peerKey{target: base.Next(), interfaceIndex: 6}
	if lookup, _ := cache.begin(extraKey, now); lookup != nil {
		t.Fatal("an unrelated probe must not exceed the limit")
	}
	cache.finish(first, peer{}, errors.New("fixture failure"))
	if lookup, lead := cache.begin(extraKey, now); lookup == nil || !lead {
		t.Fatal("finishing a probe should free a slot")
	}
	if lookup, lead := cache.begin(key, now); lookup != first || lead {
		t.Fatal("a recent failure should limit retries")
	}
	if lookup, _ := cache.begin(key, now.Add(failedPeerTTL+time.Second)); lookup != nil {
		t.Fatal("an expired failure should be removed, and the active limit should still apply")
	}
}

func TestFlowPeerCacheBoundsRememberedResults(t *testing.T) {
	cache := newPeerCache()
	target := netip.MustParseAddr("fd98:76::1")
	now := time.Now()
	for i := 0; i < maxRememberedPeers; i++ {
		lookup, lead := cache.begin(peerKey{target: target, interfaceIndex: 6}, now)
		if lookup == nil || !lead {
			t.Fatal("cache should admit a new result below its limit")
		}
		cache.finish(lookup, peer{}, nil)
		target = target.Next()
	}
	key := peerKey{target: target, interfaceIndex: 6}
	if lookup, _ := cache.begin(key, now); lookup != nil {
		t.Fatal("cache should refuse to grow beyond its result limit")
	}
	if lookup, lead := cache.begin(key, now.Add(confirmedPeerTTL+time.Second)); lookup == nil || !lead {
		t.Fatal("expired results should free cache capacity")
	}
}
