package lanx

import (
	"net/netip"
	"testing"

	"github.com/saber1360/p2plink/internal/core"
)

func TestHelloRoundTrip(t *testing.T) {
	in := Hello{ID: "alice", Port: 40000}
	out, ok := DecodeHello(EncodeHello(in))
	if !ok || out != in {
		t.Fatalf("round trip = %+v ok=%v", out, ok)
	}
	if _, ok := DecodeHello([]byte("nonsense-and-too-short")); ok {
		t.Fatal("garbage accepted as a beacon")
	}
	bad := EncodeHello(Hello{ID: "", Port: 1})
	if _, ok := DecodeHello(bad); ok {
		t.Fatal("beacon without an id accepted")
	}
}

// Host candidates must include loopback: two processes on one host are a
// legitimate LAN and loopback is the fastest path that exists.
func TestLocalCandidatesIncludeLoopback(t *testing.T) {
	got := LocalCandidates(12345)
	if len(got) == 0 {
		t.Fatal("no candidates")
	}
	found := false
	for _, c := range got {
		if c.Addr == netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 12345) {
			found = true
			if c.Tier() != core.TierLoopback {
				t.Fatalf("loopback candidate tier = %v", c.Tier())
			}
		}
		if c.Type != core.TypeHost {
			t.Fatalf("candidate type = %s", c.Type)
		}
	}
	if !found {
		t.Fatal("loopback candidate missing")
	}
	// No duplicates: a duplicated address would double every probe round.
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c.ID()] {
			t.Fatalf("duplicate candidate %s", c.ID())
		}
		seen[c.ID()] = true
	}
}
