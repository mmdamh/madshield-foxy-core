package proxy

import (
	"context"
	"net/netip"
	"testing"
)

func TestPinnedAddrRoundTrip(t *testing.T) {
	if _, ok := pinnedAddr(context.Background()); ok {
		t.Fatal("no address is pinned by default")
	}
	want := netip.MustParseAddr("203.0.113.7")
	got, ok := pinnedAddr(withPinnedAddr(context.Background(), want))
	if !ok || got != want {
		t.Fatalf("pinned %v %v", got, ok)
	}
	if _, ok := pinnedAddr(withPinnedAddr(context.Background(), netip.Addr{})); ok {
		t.Fatal("an invalid address is not a pin")
	}
}

func TestEdgeTrackedOnlyForNames(t *testing.T) {
	for _, literal := range []string{"", "127.0.0.1", "203.0.113.7", "2001:db8::1"} {
		if edgeTracked(literal) {
			t.Fatalf("%q is not a name and must not use the edge book", literal)
		}
	}
	if !edgeTracked("proxy.example.net") {
		t.Fatal("a proxy name uses the edge book")
	}
}
