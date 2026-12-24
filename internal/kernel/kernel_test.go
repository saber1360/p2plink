package kernel

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/saber1360/p2plink/internal/core"
	"github.com/saber1360/p2plink/internal/labnet"
	"github.com/saber1360/p2plink/internal/relay"
	"github.com/saber1360/p2plink/internal/udpio"
)

// labWire adapts a labnet socket to the kernel Transport interface. Using the
// real kernel against the simulated NAT keeps the tests honest: the code under
// test is exactly the code that ships.
type labWire struct {
	sock *labnet.Socket
	in   chan udpio.Inbound
}

func newLabWire(s *labnet.Socket) *labWire {
	w := &labWire{sock: s, in: make(chan udpio.Inbound, 512)}
	s.Recv = func(from netip.AddrPort, data []byte) {
		select {
		case w.in <- udpio.Inbound{From: from, Payload: data, At: time.Now()}:
		default:
		}
	}
	return w
}

func (w *labWire) Send(to netip.AddrPort, payload []byte) error { return w.sock.Send(to, payload) }
func (w *labWire) Local() netip.AddrPort                        { return w.sock.LocalAddr() }
func (w *labWire) Inbound() <-chan udpio.Inbound                { return w.in }

type labPair struct {
	net  *labnet.Network
	a, b *Session
	wa   *labWire
	wb   *labWire
}

func newLabPair(t *testing.T, profA, profB labnet.Profile, tune func(*Config, *Config)) *labPair {
	t.Helper()
	n := labnet.New()
	stunNode := n.AddNode("stun", labnet.Profile{})
	stun := netip.AddrPortFrom(stunNode.PublicIP(), 3478)
	nodeA := n.AddNode("a", profA)
	nodeB := n.AddNode("b", profB)
	sockA := nodeA.Dial()
	sockB := nodeB.Dial()
	pubA := sockA.Reflexive(stun)
	pubB := sockB.Reflexive(stun)
	if !pubA.IsValid() || !pubB.IsValid() {
		t.Fatal("labnet reflexive lookup failed")
	}
	wa := newLabWire(sockA)
	wb := newLabWire(sockB)

	secret := []byte("test-secret")
	cfgA := Config{
		ID: "a", Peer: "b", Secret: secret, Transport: wa,
		LocalCands: []core.Candidate{{Type: core.TypeSrflx, Addr: pubA}},
		PeerCands:  []core.Candidate{{Type: core.TypeSrflx, Addr: pubB}},
		Keepalive:  100 * time.Millisecond, Consent: 100 * time.Millisecond,
		DeadMisses: 3, PunchWindow: 400 * time.Millisecond, PunchPacing: 10 * time.Millisecond,
		LANGraceWindow: 200 * time.Millisecond, BackoffBase: 50 * time.Millisecond,
		Sess: relay.SessionTag(secret, "a", "b"),
	}
	cfgB := cfgA
	cfgB.ID, cfgB.Peer = "b", "a"
	cfgB.Transport = wb
	cfgB.LocalCands = []core.Candidate{{Type: core.TypeSrflx, Addr: pubB}}
	cfgB.PeerCands = []core.Candidate{{Type: core.TypeSrflx, Addr: pubA}}
	if tune != nil {
		tune(&cfgA, &cfgB)
	}

	sa, err := New(cfgA)
	if err != nil {
		t.Fatalf("session a: %v", err)
	}
	sb, err := New(cfgB)
	if err != nil {
		t.Fatalf("session b: %v", err)
	}
	return &labPair{net: n, a: sa, b: sb, wa: wa, wb: wb}
}

func (p *labPair) run(ctx context.Context, t *testing.T) {
	t.Helper()
	go func() { _ = p.a.Run(ctx) }()
	go func() { _ = p.b.Run(ctx) }()
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func waitConnected(t *testing.T, d time.Duration, pairs ...*Session) {
	t.Helper()
	waitFor(t, "both sessions connected", d, func() bool {
		for _, s := range pairs {
			if !s.Connected() {
				return false
			}
		}
		return true
	})
}

func expectData(t *testing.T, from, to *Session, payload string, d time.Duration) {
	t.Helper()
	if err := from.Send([]byte(payload)); err != nil {
		t.Fatalf("send: %v", err)
	}
	select {
	case got := <-to.Recv():
		if string(got) != payload {
			t.Fatalf("payload = %q, want %q", got, payload)
		}
	case <-time.After(d):
		t.Fatalf("payload %q not delivered", payload)
	}
}

// A plain cone-to-cone pair must connect on the first race and carry data.
func TestSessionPunchesThroughConeNAT(t *testing.T) {
	prof := labnet.Profile{Mapping: labnet.MappingEIM, Filtering: labnet.FilterEIF, PortBase: 40000}
	p := newLabPair(t, prof, prof, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.run(ctx, t)

	waitConnected(t, 2*time.Second, p.a, p.b)
	if st := p.a.State(); st != StateDirect {
		t.Fatalf("state = %s, want %s", st, StateDirect)
	}
	expectData(t, p.a, p.b, "hello-b", time.Second)
	expectData(t, p.b, p.a, "hello-a", time.Second)

	snap := p.a.Snapshot()
	// At least one side must have punched: someone's probe had to arrive first.
	if probes := snap.PunchProbes + p.b.Snapshot().PunchProbes; probes == 0 {
		t.Fatal("no punch probes recorded")
	}
	// The responder learns its RTT only from the next keepalive round trip, so
	// the sample may land on either side first.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if pathSamples(p.a) > 0 || pathSamples(p.b) > 0 {
			break
		}
		if time.Now().After(deadline) {
			for _, p := range p.a.paths {
				t.Logf("path %s sent=%d acked=%d pending=%d lastRecv=%s",
					p.cand.ID(), p.probeSent, p.ackSeen, len(p.probes), p.lastRecv.Format("15:04:05.000"))
			}
			t.Fatalf("no RTT sample on the active path: %+v", p.a.Snapshot().Paths)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pathSamples reports the RTT samples of a session's active path.
func pathSamples(s *Session) int {
	for _, p := range s.Snapshot().Paths {
		if p.Active {
			return p.Samples
		}
	}
	return 0
}

// The keepalive must hold the NAT mapping open. Without it the mapping ages out
// after 1.2s and the session dies even though nothing "broke".
func TestKeepaliveHoldsNATAging(t *testing.T) {
	prof := labnet.Profile{
		Mapping: labnet.MappingEIM, Filtering: labnet.FilterEIF,
		PortBase: 41000, Timeout: 1200 * time.Millisecond,
	}
	p := newLabPair(t, prof, prof, func(a, b *Config) {
		a.Keepalive, b.Keepalive = 300*time.Millisecond, 300*time.Millisecond
		a.Consent, b.Consent = 300*time.Millisecond, 300*time.Millisecond
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.run(ctx, t)
	waitConnected(t, 2*time.Second, p.a, p.b)

	time.Sleep(2600 * time.Millisecond) // longer than the 1.2s mapping timeout
	if !p.a.Connected() || !p.b.Connected() {
		t.Fatalf("keepalive failed to hold the mapping: a=%s b=%s", p.a.State(), p.b.State())
	}
	expectData(t, p.a, p.b, "still-alive", time.Second)
}

// Pulling the cable must be detected quickly and repaired by the level-1
// re-punch, without a full session rebuild.
func TestRecoveryAfterBlackout(t *testing.T) {
	prof := labnet.Profile{Mapping: labnet.MappingEIM, Filtering: labnet.FilterEIF, PortBase: 42000}
	p := newLabPair(t, prof, prof, func(a, b *Config) {
		a.Keepalive, b.Keepalive = 80*time.Millisecond, 80*time.Millisecond
		a.Consent, b.Consent = 80*time.Millisecond, 80*time.Millisecond
		a.DeadMisses, b.DeadMisses = 2, 2
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p.run(ctx, t)
	waitConnected(t, 2*time.Second, p.a, p.b)

	p.net.SetBlackout(true)
	waitFor(t, "path death detected", 2*time.Second, func() bool {
		return !p.a.Connected() || p.a.State() == StateRecovering || p.a.State() == StateDegraded
	})
	// Stay dark until the ladder has actually fired: a probe cannot revive the
	// path while the link is down, so the attempt proves recovery is running.
	waitFor(t, "recovery attempt while dark", 3*time.Second, func() bool {
		return p.a.Snapshot().Recoveries > 0
	})
	p.net.SetBlackout(false)
	waitFor(t, "recovery", 6*time.Second, func() bool {
		return p.a.Connected() && p.b.Connected()
	})
	expectData(t, p.a, p.b, "back-again", 2*time.Second)

	if got := p.a.Snapshot().Recoveries; got == 0 {
		t.Fatal("recovery counter was not incremented")
	}
}

// A symmetric-to-symmetric pair cannot punch at all. The labnet nodes here have
// no route to the relay, which is exactly the case the kernel must not lie
// about: no direct path, and no "connected" claim either.
func TestSymmetricNATNeverClaimsDirect(t *testing.T) {
	prof := labnet.Profile{Mapping: labnet.MappingAPDM, Filtering: labnet.FilterAPDF, PortBase: 43000}
	p := newLabPair(t, prof, prof, func(a, b *Config) {
		a.PunchWindow, b.PunchWindow = 300*time.Millisecond, 300*time.Millisecond
	})
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	p.run(ctx, t)
	time.Sleep(time.Second)
	if p.a.Connected() {
		t.Fatalf("symmetric-to-symmetric reported a direct path: %s", p.a.Snapshot().Path)
	}
}
