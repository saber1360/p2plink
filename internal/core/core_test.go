package core

import (
	"net/netip"
	"testing"
	"time"
)

func mk(t *testing.T, typ CandType, addr string) Candidate {
	t.Helper()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("parse %s: %v", addr, err)
	}
	return Candidate{Type: typ, Addr: ap, Source: "test"}
}

func TestTierClassification(t *testing.T) {
	cases := []struct {
		cand Candidate
		want Tier
	}{
		{mk(t, TypeHost, "127.0.0.1:5000"), TierLoopback},
		{mk(t, TypeHost, "[::1]:5000"), TierLoopback},
		{mk(t, TypeHost, "192.168.1.4:5000"), TierLAN},
		{mk(t, TypeHost, "10.0.0.9:5000"), TierLAN},
		{mk(t, TypeHost, "[fd00::1]:5000"), TierLAN},
		{mk(t, TypeHost, "[fe80::1]:5000"), TierLAN},
		{mk(t, TypeSrflx, "203.0.113.9:40000"), TierDirect},
		{mk(t, TypePrflx, "[2001:db8::5]:40000"), TierDirect},
		{mk(t, TypeRelay, "203.0.113.9:3478"), TierRelay},
	}
	for _, c := range cases {
		if got := c.cand.Tier(); got != c.want {
			t.Errorf("%s tier = %v, want %v", c.cand.Addr, got, c.want)
		}
	}
}

func TestPriorityPrefersHostThenTier(t *testing.T) {
	host := mk(t, TypeHost, "192.168.1.4:5000")
	srflx := mk(t, TypeSrflx, "203.0.113.9:40000")
	relay := mk(t, TypeRelay, "203.0.113.9:3478")
	if !(host.Priority() > srflx.Priority() && srflx.Priority() > relay.Priority()) {
		t.Fatalf("priorities not monotonic: %d %d %d", host.Priority(), srflx.Priority(), relay.Priority())
	}
}

func TestSortAndDedup(t *testing.T) {
	in := []Candidate{
		mk(t, TypeRelay, "203.0.113.9:3478"),
		mk(t, TypeSrflx, "203.0.113.9:40000"),
		mk(t, TypeHost, "192.168.1.4:5000"),
		mk(t, TypeHost, "192.168.1.4:5000"),
	}
	got := DedupCandidates(append([]Candidate(nil), in...))
	if len(got) != 3 {
		t.Fatalf("dedup = %d, want 3", len(got))
	}
	SortCandidates(got)
	if got[0].Tier() != TierLAN || got[len(got)-1].Tier() != TierRelay {
		t.Fatalf("sort order wrong: %v", got)
	}
}

// A LAN path must win over a much better RTT WAN path: that is the whole
// point of "LAN first".
func TestArbiterLANBeatsFasterWAN(t *testing.T) {
	a := NewArbiter(DefaultArbiterConfig())
	now := time.Now()
	wan := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	a.Add(wan, now)
	a.Observe(wan.Cand.ID(), 4, now)
	if p, _ := a.Select(now); p == nil || p.Cand.Tier() != TierDirect {
		t.Fatal("expected WAN as the only measured path")
	}
	// LAN appears later, with a much worse RTT, and still must preempt.
	lan := NewPath(mk(t, TypeHost, "192.168.1.20:5000"), now)
	a.Add(lan, now)
	a.Observe(lan.Cand.ID(), 40, now.Add(time.Second))
	p, reason := a.Select(now.Add(time.Second))
	if p == nil || p.Cand.Tier() != TierLAN {
		t.Fatalf("LAN did not preempt WAN (reason=%q)", reason)
	}
}

func TestArbiterLANPin(t *testing.T) {
	a := NewArbiter(DefaultArbiterConfig())
	now := time.Now()
	lan := NewPath(mk(t, TypeHost, "192.168.1.20:5000"), now)
	a.Add(lan, now)
	a.Observe(lan.Cand.ID(), 40, now)
	if p, _ := a.Select(now); p == nil || p.Cand.Tier() != TierLAN {
		t.Fatal("expected LAN as initial path")
	}
	wan := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	a.Add(wan, now)
	for i := 0; i < 20; i++ {
		ts := now.Add(time.Duration(i+1) * 10 * time.Second)
		a.Observe(wan.Cand.ID(), 1, ts)
		if p, _ := a.Select(ts); p != nil {
			t.Fatalf("switched off LAN at sample %d: %v", i, p.Cand)
		}
	}
}

func TestArbiterSameTierHysteresis(t *testing.T) {
	cfg := DefaultArbiterConfig()
	a := NewArbiter(cfg)
	now := time.Now()
	cur := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	alt := NewPath(mk(t, TypeSrflx, "203.0.113.9:41000"), now)
	a.Add(cur, now)
	a.Add(alt, now)
	a.Observe(cur.Cand.ID(), 60, now)
	if p, _ := a.Select(now); p == nil || p.Cand.ID() != cur.Cand.ID() {
		t.Fatal("expected current as initial path")
	}
	a.Observe(alt.Cand.ID(), 30, now)
	// two samples are not enough
	a.Observe(alt.Cand.ID(), 30, now)
	if p, _ := a.Select(now); p != nil {
		t.Fatal("switched before hysteresis sample count was reached")
	}
	a.Observe(alt.Cand.ID(), 30, now)
	if p, _ := a.Select(now); p == nil || p.Cand.ID() != alt.Cand.ID() {
		t.Fatal("did not switch after 3 confirming samples")
	}
}

func TestArbiterHysteresisNeedsMargin(t *testing.T) {
	a := NewArbiter(DefaultArbiterConfig())
	now := time.Now()
	cur := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	alt := NewPath(mk(t, TypeSrflx, "203.0.113.9:41000"), now)
	a.Add(cur, now)
	a.Add(alt, now)
	// Both paths get the same number of samples so that the jitter estimate
	// does not decide the comparison for us.
	for i := 0; i < 5; i++ {
		a.Observe(cur.Cand.ID(), 60, now)
	}
	a.Select(now)
	for i := 0; i < 5; i++ {
		a.Observe(alt.Cand.ID(), 57, now)
	}
	if p, r := a.Select(now.Add(20 * time.Second)); p != nil {
		t.Fatalf("switched on a 3ms gain (%s), 5ms margin required", r)
	}
}

func TestArbiterCooldown(t *testing.T) {
	cfg := DefaultArbiterConfig()
	a := NewArbiter(cfg)
	now := time.Now()
	cur := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	alt := NewPath(mk(t, TypeSrflx, "203.0.113.9:41000"), now)
	other := NewPath(mk(t, TypeSrflx, "203.0.113.9:42000"), now)
	a.Add(cur, now)
	a.Add(alt, now)
	a.Add(other, now)
	a.Observe(cur.Cand.ID(), 60, now)
	a.Select(now)
	a.Observe(alt.Cand.ID(), 40, now)
	a.Observe(alt.Cand.ID(), 40, now)
	a.Observe(alt.Cand.ID(), 40, now)
	if p, _ := a.Select(now.Add(2 * time.Second)); p == nil || p.Cand.ID() != alt.Cand.ID() {
		t.Fatal("expected switch to alt")
	}
	// Immediately try to move again: cooldown must block it.
	a.Observe(other.Cand.ID(), 10, now.Add(3*time.Second))
	a.Observe(other.Cand.ID(), 10, now.Add(4*time.Second))
	a.Observe(other.Cand.ID(), 10, now.Add(5*time.Second))
	if p, r := a.Select(now.Add(6 * time.Second)); p != nil {
		t.Fatalf("switched during cooldown (%s)", r)
	}
	if p, _ := a.Select(now.Add(30 * time.Second)); p == nil || p.Cand.ID() != other.Cand.ID() {
		t.Fatal("did not switch after cooldown")
	}
}

func TestArbiterDeadCurrentSwitchesImmediately(t *testing.T) {
	a := NewArbiter(DefaultArbiterConfig())
	now := time.Now()
	cur := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	alt := NewPath(mk(t, TypeSrflx, "203.0.113.9:41000"), now)
	a.Add(cur, now)
	a.Add(alt, now)
	a.Observe(cur.Cand.ID(), 20, now)
	a.Observe(alt.Cand.ID(), 400, now)
	a.Select(now)
	if p, _ := a.Select(now.Add(time.Second)); p != nil {
		t.Fatal("unexpected switch while healthy")
	}
	for i := 0; i < 3; i++ {
		a.Miss(cur.Cand.ID(), 3, now.Add(2*time.Second))
	}
	p, _ := a.Select(now.Add(2 * time.Second))
	if p == nil || p.Cand.ID() != alt.Cand.ID() {
		t.Fatal("dead current path must fail over immediately, cooldown does not apply")
	}
}

func TestScorePenalties(t *testing.T) {
	now := time.Now()
	clean := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	clean.ObserveRTT(30)
	lossy := NewPath(mk(t, TypeSrflx, "203.0.113.9:41000"), now)
	lossy.ObserveRTT(30)
	for i := 0; i < 10; i++ {
		lossy.ObserveLoss(true)
	}
	if lossy.Score() <= clean.Score() {
		t.Fatalf("loss not penalised: %f vs %f", lossy.Score(), clean.Score())
	}
	v6 := NewPath(mk(t, TypeSrflx, "[2001:db8::5]:40000"), now)
	v6.ObserveRTT(30)
	if v6.Score() >= clean.Score() {
		t.Fatal("IPv6 bias not applied")
	}
}

func TestObserveRTTEstimators(t *testing.T) {
	now := time.Now()
	p := NewPath(mk(t, TypeSrflx, "203.0.113.9:40000"), now)
	p.ObserveRTT(100)
	if p.SRTT != 100 || p.RTTVar != 50 {
		t.Fatalf("first sample init wrong: %v %v", p.SRTT, p.RTTVar)
	}
	p.ObserveRTT(0)
	if p.SRTT >= 100 || p.SRTT <= 0 {
		t.Fatalf("EWMA did not move towards the new sample: %v", p.SRTT)
	}
}
