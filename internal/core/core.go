// Package core holds the transport-agnostic primitives of the connection
// kernel: candidates, path quality estimation and the path arbiter.
//
// The arbiter is deliberately tier-strict: a LAN path always beats a WAN
// path, and a direct path always beats a relay path, no matter what the RTT
// says. That single rule removes an entire class of path flapping.
package core

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// Tier is a coarse path class. Lower is better and always wins.
type Tier int

const (
	// TierLoopback is same-host traffic (127.0.0.0/8, ::1).
	TierLoopback Tier = iota
	// TierLAN is same-LAN traffic (RFC1918, ULA, link-local). Always preferred.
	TierLAN
	// TierDirect is a public pinhole punched through NAT.
	TierDirect
	// TierRelay is a stateless relay hop.
	TierRelay
)

func (t Tier) String() string {
	switch t {
	case TierLoopback:
		return "loopback"
	case TierLAN:
		return "lan"
	case TierDirect:
		return "direct"
	case TierRelay:
		return "relay"
	}
	return "unknown"
}

// CandType mirrors ICE candidate types plus a LAN discovery source.
type CandType string

const (
	TypeHost  CandType = "host"
	TypeMDNS  CandType = "mdns"
	TypeSrflx CandType = "srflx"
	TypePrflx CandType = "prflx"
	TypeRelay CandType = "relay"
)

// Candidate is one reachable transport address for a peer or for us.
type Candidate struct {
	Type   CandType       `json:"type"`
	Addr   netip.AddrPort `json:"addr"`
	Source string         `json:"source,omitempty"`
	Since  time.Time      `json:"since,omitempty"`
}

// ID is stable and used as the arbiter key.
func (c Candidate) ID() string { return string(c.Type) + "|" + c.Addr.String() }

// IsIPv6 reports whether the candidate address is IPv6.
func (c Candidate) IsIPv6() bool { return c.Addr.Addr().Is6() }

// Tier maps a candidate onto its path class.
func (c Candidate) Tier() Tier {
	if c.Type == TypeRelay {
		return TierRelay
	}
	ip := c.Addr.Addr().Unmap()
	if ip.IsLoopback() {
		return TierLoopback
	}
	if IsLANAddress(ip) {
		return TierLAN
	}
	return TierDirect
}

// Priority follows the RFC 8445 shape (type preference in the high byte) so
// that local ordering matches what an ICE stack would do.
func (c Candidate) Priority() uint32 {
	var typePref uint32
	switch c.Type {
	case TypeHost, TypeMDNS:
		typePref = 126
	case TypePrflx:
		typePref = 110
	case TypeSrflx:
		typePref = 100
	case TypeRelay:
		typePref = 0
	}
	localPref := uint32(65535 - int(c.Tier())*1000)
	var v6 uint32
	if c.IsIPv6() {
		v6 = 1
	}
	return typePref<<24 | (localPref<<8)&0xFFFF00 | v6
}

// IsLANAddress reports whether ip is only routable inside a local network.
func IsLANAddress(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	if ip.IsLinkLocalUnicast() {
		return true
	}
	return ip.IsPrivate()
}

// SortCandidates orders candidates best-first (tier, then priority).
func SortCandidates(cs []Candidate) {
	sort.SliceStable(cs, func(i, j int) bool {
		ti, tj := cs[i].Tier(), cs[j].Tier()
		if ti != tj {
			return ti < tj
		}
		return cs[i].Priority() > cs[j].Priority()
	})
}

// DedupCandidates removes duplicate addresses, keeping the first occurrence.
func DedupCandidates(cs []Candidate) []Candidate {
	seen := make(map[string]struct{}, len(cs))
	out := cs[:0]
	for _, c := range cs {
		if _, ok := seen[c.ID()]; ok {
			continue
		}
		seen[c.ID()] = struct{}{}
		out = append(out, c)
	}
	return out
}

// ParseCandidates turns "host|1.2.3.4:5" style strings into candidates.
func ParseCandidates(strs []string) ([]Candidate, error) {
	out := make([]Candidate, 0, len(strs))
	for _, s := range strs {
		var typ CandType
		var addrStr string
		for i := 0; i < len(s); i++ {
			if s[i] == '|' {
				typ = CandType(s[:i])
				addrStr = s[i+1:]
				break
			}
		}
		if addrStr == "" {
			typ = TypeHost
			addrStr = s
		}
		ap, err := netip.ParseAddrPort(addrStr)
		if err != nil {
			return nil, fmt.Errorf("bad candidate %q: %w", s, err)
		}
		out = append(out, Candidate{Type: typ, Addr: ap, Source: "cli"})
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Path quality
// ---------------------------------------------------------------------------

const (
	ewmaAlpha = 0.2
	// lossDecay is how fast the loss estimate forgets old loss events.
	lossDecay = 0.8
	// lossPenaltyMS converts a loss ratio into milliseconds of "cost".
	lossPenaltyMS = 200.0
	// ipv6BiasMS rewards IPv6 inside a tier (fewer NAT touches, no CGNAT).
	ipv6BiasMS = 3.0
)

// Path is one candidate plus its measured quality.
type Path struct {
	Cand Candidate `json:"cand"`
	Peer string    `json:"peer,omitempty"`

	SRTT   float64 `json:"srtt_ms"`
	RTTVar float64 `json:"rttvar_ms"`
	Loss   float64 `json:"loss"`
	// Instability counts how many times this path died. Stable paths win ties.
	Instability int `json:"instability"`

	FirstSeen time.Time `json:"first_seen"`
	LastRecv  time.Time `json:"last_recv"`
	LastSent  time.Time `json:"last_sent"`

	Samples int  `json:"samples"`
	Missed  int  `json:"missed"`
	Dead    bool `json:"dead"`

	Active bool `json:"active"`
}

// NewPath builds a path with sane initial estimates.
func NewPath(c Candidate, now time.Time) *Path {
	return &Path{Cand: c, FirstSeen: now, SRTT: -1, RTTVar: 0}
}

// ObserveRTT feeds one RTT sample (milliseconds) into the EWMA estimators.
func (p *Path) ObserveRTT(ms float64) {
	if ms < 0 {
		return
	}
	if p.Samples == 0 || p.SRTT < 0 {
		p.SRTT = ms
		p.RTTVar = ms / 2
	} else {
		delta := ms - p.SRTT
		p.SRTT += ewmaAlpha * delta
		p.RTTVar = 0.75*p.RTTVar + 0.25*abs(delta)
	}
	p.Samples++
}

// ObserveLoss feeds one loss observation.
func (p *Path) ObserveLoss(lost bool) {
	var x float64
	if lost {
		x = 1
	}
	p.Loss = lossDecay*p.Loss + (1-lossDecay)*x
}

// Score is the single number the arbiter compares. Lower is better.
func (p *Path) Score() float64 {
	srtt := p.SRTT
	if srtt < 0 {
		srtt = 50 // unknown paths start neutral, never win on paper alone
	}
	s := srtt + 2*p.RTTVar + lossPenaltyMS*p.Loss + 5*float64(p.Instability)
	if p.Cand.IsIPv6() {
		s -= ipv6BiasMS
	}
	if s < 0 {
		s = 0
	}
	return s
}

// Healthy reports whether this path currently looks usable.
func (p *Path) Healthy() bool {
	return !p.Dead && p.Missed == 0
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

// ---------------------------------------------------------------------------
// Arbiter
// ---------------------------------------------------------------------------

// ArbiterConfig tunes switching behaviour.
type ArbiterConfig struct {
	// HysteresisMS is how much better a same-tier challenger must be.
	HysteresisMS float64
	// HysteresisSamples is how many consecutive samples must confirm it.
	HysteresisSamples int
	// Cooldown blocks same-tier switches right after a switch.
	Cooldown time.Duration
	// PinLAN forbids leaving a healthy LAN path for anything worse.
	PinLAN bool
}

// DefaultArbiterConfig is the tuned baseline.
func DefaultArbiterConfig() ArbiterConfig {
	return ArbiterConfig{
		HysteresisMS:      5,
		HysteresisSamples: 3,
		Cooldown:          10 * time.Second,
		PinLAN:            true,
	}
}

// Switch records a path change for telemetry.
type Switch struct {
	At     time.Time
	From   string
	To     string
	Reason string
	FromT  Tier
	ToT    Tier
}

// Arbiter owns the "which path do we send on" decision.
type Arbiter struct {
	cfg ArbiterConfig

	paths   map[string]*Path
	current string
	better  map[string]int
	at      time.Time
	lastSw  time.Time

	switches []Switch
}

// NewArbiter builds an arbiter.
func NewArbiter(cfg ArbiterConfig) *Arbiter {
	if cfg.HysteresisSamples <= 0 {
		cfg.HysteresisSamples = 3
	}
	if cfg.HysteresisMS <= 0 {
		cfg.HysteresisMS = 5
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 10 * time.Second
	}
	return &Arbiter{
		cfg:    cfg,
		paths:  make(map[string]*Path),
		better: make(map[string]int),
	}
}

// Add registers a path. Existing quality is preserved across re-registration.
func (a *Arbiter) Add(p *Path, now time.Time) {
	if p == nil {
		return
	}
	if old, ok := a.paths[p.Cand.ID()]; ok {
		old.Dead = false
		old.Missed = 0
		return
	}
	p.FirstSeen = now
	p.LastRecv = now
	a.paths[p.Cand.ID()] = p
}

// Remove drops a path.
func (a *Arbiter) Remove(id string) {
	delete(a.paths, id)
	delete(a.better, id)
	if a.current == id {
		a.current = ""
	}
}

// Get returns a path by id.
func (a *Arbiter) Get(id string) (*Path, bool) {
	p, ok := a.paths[id]
	return p, ok
}

// Paths returns all known paths, best-first.
func (a *Arbiter) Paths() []*Path {
	out := make([]*Path, 0, len(a.paths))
	for _, p := range a.paths {
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Cand.Tier() != out[j].Cand.Tier() {
			return out[i].Cand.Tier() < out[j].Cand.Tier()
		}
		return out[i].Score() < out[j].Score()
	})
	return out
}

// Current returns the active path, or nil.
func (a *Arbiter) Current() *Path {
	if a.current == "" {
		return nil
	}
	return a.paths[a.current]
}

// CurrentID returns the active path id.
func (a *Arbiter) CurrentID() string { return a.current }

// Observe records one sample for a path and marks it alive. It also clears the
// miss counter, so keepalive accounting and RTT accounting stay in one place.
func (a *Arbiter) Observe(id string, rttMS float64, now time.Time) {
	p, ok := a.paths[id]
	if !ok {
		return
	}
	if rttMS >= 0 {
		p.ObserveRTT(rttMS)
		p.ObserveLoss(false)
	}
	p.LastRecv = now
	p.Missed = 0
	p.Dead = false
	a.noteQuality(id)
}

// Miss marks one keepalive interval without any received packet.
func (a *Arbiter) Miss(id string, threshold int, now time.Time) {
	p, ok := a.paths[id]
	if !ok {
		return
	}
	p.ObserveLoss(true)
	p.Missed++
	if p.Missed >= threshold && !p.Dead {
		p.Dead = true
		p.Instability++
	}
	a.noteQuality(id)
}

// MarkDead forces a path out of service (e.g. socket error).
func (a *Arbiter) MarkDead(id string) {
	if p, ok := a.paths[id]; ok && !p.Dead {
		p.Dead = true
		p.Missed = maxInt(p.Missed, 1)
		p.Instability++
	}
}

func (a *Arbiter) noteQuality(id string) {
	p, ok := a.paths[id]
	if !ok || a.current == "" || id == a.current {
		return
	}
	cur, ok := a.paths[a.current]
	if !ok {
		return
	}
	if cur.Cand.Tier() != p.Cand.Tier() {
		return // cross-tier decisions do not use the sample counter
	}
	if p.Score() < cur.Score()-a.cfg.HysteresisMS {
		a.better[id]++
	} else {
		a.better[id] = 0
	}
}

// Select decides whether to switch. It returns the new path (nil if no change)
// and a human readable reason.
func (a *Arbiter) Select(now time.Time) (*Path, string) {
	a.at = now
	cur := a.Current()

	if cur != nil && !cur.Dead && cur.Missed == 0 {
		// Current is fine; only a strictly better tier or a confirmed
		// same-tier challenger may take over.
		best, reason := a.challenger(cur, now)
		if best == nil {
			return nil, ""
		}
		return a.switchTo(best, reason, now), reason
	}

	// Current is dead or missing: pick the best healthy path, ignore cooldown.
	best := a.bestHealthy()
	if best == nil {
		return nil, ""
	}
	if cur != nil && best.Cand.ID() == cur.Cand.ID() {
		best.Dead = false
		best.Missed = 0
		return nil, ""
	}
	reason := "current dead"
	if cur == nil {
		reason = "no current path"
	}
	return a.switchTo(best, reason, now), reason
}

func (a *Arbiter) challenger(cur *Path, now time.Time) (*Path, string) {
	var cand *Path
	reason := ""
	for _, p := range a.paths {
		if p.Cand.ID() == cur.Cand.ID() || p.Dead || p.Missed > 0 {
			continue
		}
		if p.Samples == 0 {
			continue // unmeasured paths never preempt a live one
		}
		tierBetter := p.Cand.Tier() < cur.Cand.Tier()
		if !tierBetter {
			if a.cfg.PinLAN && cur.Cand.Tier() <= TierLAN {
				continue // stay on LAN no matter what
			}
			if now.Sub(a.lastSw) < a.cfg.Cooldown {
				continue
			}
			if a.better[p.Cand.ID()] < a.cfg.HysteresisSamples {
				continue
			}
			if p.Score() >= cur.Score()-a.cfg.HysteresisMS {
				continue
			}
			reason = fmt.Sprintf("same-tier better by %.1fms", cur.Score()-p.Score())
		} else {
			reason = fmt.Sprintf("tier upgrade %s->%s", cur.Cand.Tier(), p.Cand.Tier())
		}
		if cand == nil || p.Cand.Tier() < cand.Cand.Tier() ||
			(p.Cand.Tier() == cand.Cand.Tier() && p.Score() < cand.Score()) {
			cand = p
		}
	}
	return cand, reason
}

func (a *Arbiter) bestHealthy() *Path {
	var best *Path
	for _, p := range a.paths {
		if p.Dead || p.Missed > 0 {
			continue
		}
		if best == nil {
			best = p
			continue
		}
		// A measured path always outranks an unmeasured one: we have proof
		// that packets flow on one of them and none on the other.
		bestMeasured := best.Samples > 0
		pMeasured := p.Samples > 0
		if pMeasured != bestMeasured {
			if pMeasured {
				best = p
			}
			continue
		}
		if p.Cand.Tier() < best.Cand.Tier() {
			best = p
			continue
		}
		if p.Cand.Tier() == best.Cand.Tier() && p.Score() < best.Score() {
			best = p
		}
	}
	return best
}

func (a *Arbiter) switchTo(p *Path, reason string, now time.Time) *Path {
	from := a.current
	fromTier := TierRelay
	if cur := a.Current(); cur != nil {
		fromTier = cur.Cand.Tier()
		cur.Active = false
	}
	a.current = p.Cand.ID()
	p.Active = true
	if from != "" {
		// The very first selection is not a switch: it must not start a
		// cooldown, otherwise a legitimate first hop would be locked in.
		a.lastSw = now
	}
	// reset confirmation counters: any challenger must re-earn them
	for k := range a.better {
		a.better[k] = 0
	}
	a.switches = append(a.switches, Switch{
		At: now, From: from, To: p.Cand.ID(), Reason: reason,
		FromT: fromTier, ToT: p.Cand.Tier(),
	})
	if len(a.switches) > 64 {
		a.switches = a.switches[len(a.switches)-64:]
	}
	return p
}

// Switches returns the recent switch history.
func (a *Arbiter) Switches() []Switch {
	out := make([]Switch, len(a.switches))
	copy(out, a.switches)
	return out
}

// BestTier returns the best tier among healthy paths.
func (a *Arbiter) BestTier() (Tier, bool) {
	b := a.bestHealthy()
	if b == nil {
		return TierRelay, false
	}
	return b.Cand.Tier(), true
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
