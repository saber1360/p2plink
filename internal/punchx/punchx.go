// Package punchx implements the punching strategies: blind, RTT-synchronised
// (DCUtR style) and birthday-paradox port scanning. All three share one
// sender abstraction so the session kernel can swap strategies without touching
// the socket layer.
package punchx

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// Sender is anything that can emit one datagram to a public address.
type Sender interface {
	Send(to netip.AddrPort, b []byte) error
}

// Options tunes a punch attempt.
type Options struct {
	// Pacing is the gap between probe rounds. 20ms is aggressive but keeps
	// the NAT session table happy; going below 10ms trips some IDS.
	Pacing time.Duration
	// Window bounds the whole attempt.
	Window time.Duration
	// StartAt schedules the first datagram. RTT-synchronised punching sets
	// this to now+RTT/2 so both sides open their pinholes at the same instant.
	StartAt time.Time
	// Payload is copied into every probe.
	Payload []byte
	// Targets are probed in round robin order.
	Targets []netip.AddrPort
}

// Result reports what happened.
type Result struct {
	Target   netip.AddrPort
	Attempts int
	Hit      bool
	Elapsed  time.Duration
	// TimedOut means the window closed without any inbound packet.
	TimedOut bool
}

// DefaultPacing is the tuned inter-probe gap.
const DefaultPacing = 20 * time.Millisecond

// DefaultWindow is long enough for 3 RTTs at 400ms plus jitter, short enough
// that a dead candidate does not delay the relay fallback.
const DefaultWindow = 1500 * time.Millisecond

// FireAt computes the locally scheduled send time for synchronised punching.
// The estimate comes from the signalling/relay RTT, which is why the relay
// channel doubles as the clock synchroniser.
func FireAt(now time.Time, pathRTT time.Duration) time.Time {
	half := pathRTT / 2
	// Clamp: a huge RTT estimate must not stall the connection attempt.
	if half > 250*time.Millisecond {
		half = 250 * time.Millisecond
	}
	if half < 0 {
		half = 0
	}
	return now.Add(half)
}

// Punch sends probes at every target until one of them answers, the window
// expires, or the context is cancelled. Inbound packets are delivered by the
// caller through heard: the first address received there wins.
func Punch(ctx context.Context, snd Sender, opt Options, heard <-chan netip.AddrPort) Result {
	if opt.Pacing <= 0 {
		opt.Pacing = DefaultPacing
	}
	if opt.Window <= 0 {
		opt.Window = DefaultWindow
	}
	res := Result{}
	start := time.Now()
	if len(opt.Targets) == 0 {
		res.TimedOut = true
		return res
	}

	deadline := start.Add(opt.Window)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	if !opt.StartAt.IsZero() {
		wait := time.Until(opt.StartAt)
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				res.TimedOut = true
				return res
			case <-t.C:
			}
		}
	}

	tick := time.NewTicker(opt.Pacing)
	defer tick.Stop()
	i := 0
	for {
		// Drain any success before spending another round of packets.
		select {
		case from := <-heard:
			res.Hit = true
			res.Target = from
			res.Elapsed = time.Since(start)
			confirm(snd, from, opt.Payload)
			return res
		default:
		}
		if time.Now().After(deadline) {
			res.TimedOut = true
			res.Elapsed = time.Since(start)
			return res
		}
		target := opt.Targets[i%len(opt.Targets)]
		i++
		if err := snd.Send(target, probePayload(opt.Payload, i)); err == nil {
			res.Attempts++
		}
		select {
		case <-ctx.Done():
			res.TimedOut = true
			res.Elapsed = time.Since(start)
			return res
		case from := <-heard:
			res.Hit = true
			res.Target = from
			res.Elapsed = time.Since(start)
			confirm(snd, from, opt.Payload)
			return res
		case <-tick.C:
		}
	}
}

// confirm fires a short burst back at the address that just answered.
//
// This is not politeness. A punch is only complete when both mappings exist, so
// the side that received a packet must send its own immediately; otherwise the
// peer's probe lands, that peer stops probing, and the first side never gets a
// reply - the classic "one-way punch" that shows up as a half-open connection.
func confirm(snd Sender, from netip.AddrPort, payload []byte) {
	for i := 0; i < 3; i++ {
		if err := snd.Send(from, probePayload(payload, i)); err != nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func probePayload(base []byte, seq int) []byte {
	out := make([]byte, 0, len(base)+4)
	out = append(out, base...)
	out = append(out, byte(seq), byte(seq>>8), byte(seq>>16), byte(seq>>24))
	return out
}

// ---------------------------------------------------------------------------
// Birthday paradox punching
// ---------------------------------------------------------------------------

// Socket is one local port used by the birthday scan.
type Socket interface {
	Send(to netip.AddrPort, b []byte) error
	Close() error
}

// Dialer opens a new local port and wires its receive path. It must return a
// port that the NAT maps independently (a fresh mapping per socket).
type Dialer func(onRecv func(from netip.AddrPort, data []byte)) (Socket, error)

// Limiter enforces the safety rails that keep birthday punching from becoming
// a port-scan. Without these it is indistinguishable from an attack.
type Limiter struct {
	mu      sync.Mutex
	perPeer time.Duration
	last    map[string]time.Time
	sem     chan struct{}
}

// NewLimiter builds a limiter allowing one concurrent scan globally and one
// scan per peer per window.
func NewLimiter(perPeer time.Duration, globalConcurrent int) *Limiter {
	if perPeer <= 0 {
		perPeer = 10 * time.Minute
	}
	if globalConcurrent <= 0 {
		globalConcurrent = 1
	}
	return &Limiter{
		perPeer: perPeer,
		last:    make(map[string]time.Time),
		sem:     make(chan struct{}, globalConcurrent),
	}
}

// Acquire reserves a scan slot. It returns false when the peer is cooling down
// or another scan is running.
func (l *Limiter) Acquire(peer string, now time.Time) bool {
	l.mu.Lock()
	if t, ok := l.last[peer]; ok && now.Sub(t) < l.perPeer {
		l.mu.Unlock()
		return false
	}
	l.mu.Unlock()
	select {
	case l.sem <- struct{}{}:
		l.mu.Lock()
		l.last[peer] = now
		l.mu.Unlock()
		return true
	default:
		return false
	}
}

// Release frees the concurrency slot.
func (l *Limiter) Release() { <-l.sem }

// BirthdayConfig controls one birthday-paradox attempt.
type BirthdayConfig struct {
	// LocalPorts is how many local ports we open (paper uses 256).
	LocalPorts int
	// ProbesPerSocket is how many candidate ports we hit per socket.
	ProbesPerSocket int
	// MaxDuration hard-caps the scan.
	MaxDuration time.Duration
	// Pacing is the gap between probe batches.
	Pacing time.Duration
	// Match decides whether an inbound packet is the peer we want.
	Match func(from netip.AddrPort) bool
}

// BirthdayResult reports the outcome.
type BirthdayResult struct {
	Hit       bool
	From      netip.AddrPort
	Probes    int
	Elapsed   time.Duration
	Reason    string
	Sockets   int
	RateLimit bool
}

// Birthday runs a rate-limited birthday-paradox scan against the peer's
// predicted port list. It gives up after MaxDuration, which is the whole point:
// the technique works but must never turn into a sustained scan.
func Birthday(ctx context.Context, dial Dialer, targets []netip.AddrPort, lim *Limiter, peer string, cfg BirthdayConfig) BirthdayResult {
	if cfg.LocalPorts <= 0 {
		cfg.LocalPorts = 256
	}
	if cfg.ProbesPerSocket <= 0 {
		cfg.ProbesPerSocket = 4
	}
	if cfg.MaxDuration <= 0 {
		cfg.MaxDuration = 5 * time.Second
	}
	if cfg.Pacing <= 0 {
		cfg.Pacing = DefaultPacing
	}
	res := BirthdayResult{}
	if lim != nil && !lim.Acquire(peer, time.Now()) {
		res.RateLimit = true
		res.Reason = "rate limited"
		return res
	}
	if lim != nil {
		defer lim.Release()
	}

	start := time.Now()
	heard := make(chan netip.AddrPort, 16)
	socks := make([]Socket, 0, cfg.LocalPorts)
	defer func() {
		for _, s := range socks {
			_ = s.Close()
		}
	}()

	for i := 0; i < cfg.LocalPorts; i++ {
		s, err := dial(func(from netip.AddrPort, _ []byte) {
			if cfg.Match != nil && !cfg.Match(from) {
				return
			}
			select {
			case heard <- from:
			default:
			}
		})
		if err != nil {
			break
		}
		socks = append(socks, s)
	}
	res.Sockets = len(socks)
	if len(socks) == 0 {
		res.Reason = "no sockets"
		res.Elapsed = time.Since(start)
		return res
	}

	deadline := start.Add(cfg.MaxDuration)
	tick := time.NewTicker(cfg.Pacing)
	defer tick.Stop()
	payload := []byte("P2P-BDAY")
	budget := cfg.LocalPorts * cfg.ProbesPerSocket

	round := 0
	for {
		select {
		case from := <-heard:
			res.Hit = true
			res.From = from
			res.Elapsed = time.Since(start)
			return res
		case <-ctx.Done():
			res.Reason = "context done"
			res.Elapsed = time.Since(start)
			return res
		case <-tick.C:
		}
		if time.Now().After(deadline) {
			if res.Probes >= budget {
				res.Reason = "probe budget exhausted"
			} else {
				res.Reason = "max duration"
			}
			res.Elapsed = time.Since(start)
			return res
		}
		if res.Probes >= budget {
			continue // budget spent: only waiting for an inbound packet now
		}
		// One round: every socket probes one predicted port. That is at most
		// LocalPorts packets per Pacing tick, which is the whole budget.
		for i, s := range socks {
			if res.Probes >= budget {
				break
			}
			idx := (round*len(socks) + i) % len(targets)
			if err := s.Send(targets[idx], payload); err == nil {
				res.Probes++
			}
		}
		round++
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if b <= 0 {
		return 0
	}
	if a < b {
		return a
	}
	return b
}
