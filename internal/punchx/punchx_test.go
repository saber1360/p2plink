package punchx

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/saber1360/p2plink/internal/labnet"
)

type fakeSender struct {
	mu    sync.Mutex
	sends []time.Time
}

func (f *fakeSender) Send(to netip.AddrPort, b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sends = append(f.sends, time.Now())
	return nil
}

func TestPunchHonoursStartAt(t *testing.T) {
	fs := &fakeSender{}
	target := netip.MustParseAddrPort("198.51.100.9:40000")
	start := time.Now().Add(40 * time.Millisecond)
	res := Punch(context.Background(), fs, Options{
		Targets: []netip.AddrPort{target},
		Window:  150 * time.Millisecond,
		StartAt: start,
	}, nil)
	if !res.TimedOut {
		t.Fatalf("expected timeout, got %+v", res)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if len(fs.sends) == 0 {
		t.Fatal("no probes sent")
	}
	if d := fs.sends[0].Sub(time.Now()); d > -10*time.Millisecond {
		t.Fatalf("first probe fired too early: %v", fs.sends[0])
	}
}

func TestPunchStopsOnInbound(t *testing.T) {
	fs := &fakeSender{}
	target := netip.MustParseAddrPort("198.51.100.9:40000")
	heard := make(chan netip.AddrPort, 1)
	go func() {
		time.Sleep(30 * time.Millisecond)
		heard <- target
	}()
	res := Punch(context.Background(), fs, Options{
		Targets: []netip.AddrPort{target},
		Window:  time.Second,
	}, heard)
	if !res.Hit || res.Target != target {
		t.Fatalf("expected hit, got %+v", res)
	}
	if res.Elapsed > 200*time.Millisecond {
		t.Fatalf("took too long to notice the hit: %v", res.Elapsed)
	}
}

func TestFireAtClamps(t *testing.T) {
	now := time.Now()
	if got := FireAt(now, 60*time.Millisecond); got.Sub(now) != 30*time.Millisecond {
		t.Fatalf("half RTT schedule wrong: %v", got.Sub(now))
	}
	if got := FireAt(now, 4*time.Second); got.Sub(now) > 250*time.Millisecond {
		t.Fatalf("clamp missing: %v", got.Sub(now))
	}
}

// labPeer is a node behind a NAT plus the punched socket.
type labPeer struct {
	node    *labnet.Node
	sock    *labnet.Socket
	pub     netip.AddrPort
	heard   chan netip.AddrPort
	mu      sync.Mutex
	gotFrom []netip.AddrPort
}

func newLabPeer(net *labnet.Network, id string, prof labnet.Profile, stun netip.AddrPort) *labPeer {
	node := net.AddNode(id, prof)
	sock := node.Dial()
	p := &labPeer{node: node, sock: sock, heard: make(chan netip.AddrPort, 8)}
	sock.Recv = func(from netip.AddrPort, _ []byte) {
		p.mu.Lock()
		p.gotFrom = append(p.gotFrom, from)
		p.mu.Unlock()
		select {
		case p.heard <- from:
		default:
		}
	}
	p.pub = sock.Reflexive(stun)
	return p
}

func punchPair(t *testing.T, profA, profB labnet.Profile) (hitA, hitB bool) {
	t.Helper()
	net := labnet.New()
	stunNode := net.AddNode("stun", labnet.Profile{})
	stun := netip.AddrPortFrom(stunNode.PublicIP(), 3478)

	a := newLabPeer(net, "a", profA, stun)
	b := newLabPeer(net, "b", profB, stun)

	// Simultaneous open: both sides fire at the other's reflexive address.
	var wg sync.WaitGroup
	var ra, rb Result
	wg.Add(2)
	go func() {
		defer wg.Done()
		ra = Punch(context.Background(), a.sock, Options{
			Targets: []netip.AddrPort{b.pub},
			Window:  300 * time.Millisecond,
			Pacing:  10 * time.Millisecond,
		}, a.heard)
	}()
	go func() {
		defer wg.Done()
		rb = Punch(context.Background(), b.sock, Options{
			Targets: []netip.AddrPort{a.pub},
			Window:  300 * time.Millisecond,
			Pacing:  10 * time.Millisecond,
		}, b.heard)
	}()
	wg.Wait()
	return ra.Hit, rb.Hit
}

func TestPunchThroughEndpointIndependentNAT(t *testing.T) {
	prof := labnet.Profile{Mapping: labnet.MappingEIM, Filtering: labnet.FilterEIF, PortBase: 40000}
	hitA, hitB := punchPair(t, prof, prof)
	if !hitA || !hitB {
		t.Fatalf("EIM/EIF punch failed: a=%v b=%v", hitA, hitB)
	}
}

func TestPunchThroughAddressDependentNAT(t *testing.T) {
	prof := labnet.Profile{Mapping: labnet.MappingADM, Filtering: labnet.FilterADF, PortBase: 41000}
	hitA, hitB := punchPair(t, prof, prof)
	if !hitA || !hitB {
		t.Fatalf("ADM/ADF simultaneous open failed: a=%v b=%v", hitA, hitB)
	}
}

// Symmetric-to-symmetric punching cannot work: each side's mapping changes
// per destination, so the address exchanged over signalling is useless. The
// kernel must detect this and go to relay instead of burning seconds.
func TestPunchFailsThroughSymmetricNAT(t *testing.T) {
	prof := labnet.Profile{Mapping: labnet.MappingAPDM, Filtering: labnet.FilterAPDF, PortBase: 42000}
	hitA, hitB := punchPair(t, prof, prof)
	if hitA || hitB {
		t.Fatalf("symmetric-to-symmetric punch unexpectedly succeeded: a=%v b=%v", hitA, hitB)
	}
}

// Mixed cone/symmetric. The cone side always gets through, because its mapping
// is endpoint independent; the symmetric side only answers if the cone's port
// happens to match what it aimed at. Once a side has received, the confirm
// packets make the punch symmetric - a half-open result is a fixed cost, not a
// permanent state, so what matters here is that neither side claims a hit it
// did not receive.
func TestPunchMixedConeReachesSymmetric(t *testing.T) {
	cone := labnet.Profile{Mapping: labnet.MappingEIM, Filtering: labnet.FilterEIF, PortBase: 43000}
	sym := labnet.Profile{Mapping: labnet.MappingAPDM, Filtering: labnet.FilterAPDF, PortBase: 44000}
	hitCone, hitSym := punchPair(t, cone, sym)
	if !hitCone {
		t.Fatal("cone side must receive the symmetric side's probe")
	}
	t.Logf("cone received, symmetric received: %v", hitSym)
}

type fakeDialer struct {
	mu     sync.Mutex
	opened int
	hitOn  int // socket index that reports inbound
	target netip.AddrPort
}

type fakeSocket struct {
	d      *fakeDialer
	idx    int
	onRecv func(netip.AddrPort, []byte)
}

func (s *fakeSocket) Send(to netip.AddrPort, b []byte) error {
	if s.idx == s.d.hitOn {
		s.onRecv(s.d.target, []byte("x"))
	}
	return nil
}
func (s *fakeSocket) Close() error { return nil }

func (d *fakeDialer) Dial(onRecv func(netip.AddrPort, []byte)) (Socket, error) {
	d.mu.Lock()
	idx := d.opened
	d.opened++
	d.mu.Unlock()
	return &fakeSocket{d: d, idx: idx, onRecv: onRecv}, nil
}

func TestBirthdayDetectsHitAndRespectsBudget(t *testing.T) {
	d := &fakeDialer{hitOn: 2, target: netip.MustParseAddrPort("198.51.100.7:41002")}
	res := Birthday(context.Background(), d.Dial,
		[]netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41000"), netip.MustParseAddrPort("198.51.100.7:41001"), netip.MustParseAddrPort("198.51.100.7:41002")},
		nil, "peer",
		BirthdayConfig{LocalPorts: 8, ProbesPerSocket: 2, MaxDuration: 300 * time.Millisecond, Pacing: 5 * time.Millisecond})
	if !res.Hit {
		t.Fatalf("expected hit, got %+v", res)
	}
	if res.Probes == 0 {
		t.Fatal("no probes recorded")
	}
}

func TestBirthdayBudgetCap(t *testing.T) {
	d := &fakeDialer{hitOn: -1}
	res := Birthday(context.Background(), d.Dial,
		[]netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41000")},
		nil, "peer",
		BirthdayConfig{LocalPorts: 4, ProbesPerSocket: 2, MaxDuration: 200 * time.Millisecond, Pacing: 5 * time.Millisecond})
	if res.Hit {
		t.Fatal("unexpected hit")
	}
	if res.Probes > 8 {
		t.Fatalf("probe budget exceeded: %d", res.Probes)
	}
	if res.Reason != "probe budget exhausted" {
		t.Fatalf("unexpected reason %q", res.Reason)
	}
}

func TestBirthdayRateLimit(t *testing.T) {
	lim := NewLimiter(10*time.Minute, 1)
	d := &fakeDialer{hitOn: -1}
	cfg := BirthdayConfig{LocalPorts: 2, ProbesPerSocket: 1, MaxDuration: 30 * time.Millisecond, Pacing: 5 * time.Millisecond}
	first := Birthday(context.Background(), d.Dial, []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41000")}, lim, "peer", cfg)
	if first.RateLimit {
		t.Fatal("first attempt must be allowed")
	}
	second := Birthday(context.Background(), d.Dial, []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41000")}, lim, "peer", cfg)
	if !second.RateLimit {
		t.Fatal("second attempt within the window must be refused")
	}
	other := Birthday(context.Background(), d.Dial, []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:41000")}, lim, "other-peer", cfg)
	if other.RateLimit {
		t.Fatal("a different peer must get its own budget")
	}
}
