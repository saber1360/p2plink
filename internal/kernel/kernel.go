// Package kernel is the connection kernel: the layer that turns a set of
// candidates into a path that stays up.
//
// libwebrtc-style ICE answers exactly one question - "can these two endpoints
// exchange one packet?" - and then stops. Everything that makes a call feel
// stable lives here instead: LAN-first race ordering, bidirectional keepalive,
// consent freshness, a dead-path detector, and a three-level recovery ladder
// with backoff. The design rule is that a path is only as good as its last
// received packet, and the kernel never guesses about liveness.
package kernel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saber1360/p2plink/internal/core"
	"github.com/saber1360/p2plink/internal/natprobe"
	"github.com/saber1360/p2plink/internal/relay"
	"github.com/saber1360/p2plink/internal/secure"
	"github.com/saber1360/p2plink/internal/signal"
	"github.com/saber1360/p2plink/internal/udpio"
)

// State is the session state machine. It is deliberately small: every extra
// state is another pair of transitions to get wrong under load.
type State string

// Session states.
const (
	StateIdle       State = "IDLE"
	StateGathering  State = "GATHERING"
	StateChecking   State = "CHECKING"
	StateDirect     State = "CONNECTED_DIRECT"
	StateRelay      State = "CONNECTED_RELAY"
	StateRecovering State = "RECOVERING"
	StateDegraded   State = "DEGRADED"
	StateFailed     State = "FAILED"
)

// PathKind distinguishes a direct path from the relay hop.
type PathKind string

// Path kinds.
const (
	PathDirect PathKind = "direct"
	PathRelay  PathKind = "relay"
)

// Errors reported by the session.
var (
	ErrNoPath        = errors.New("kernel: no usable path")
	ErrNotConnected  = errors.New("kernel: not connected")
	ErrClosed        = errors.New("kernel: session closed")
	ErrNoCredentials = errors.New("kernel: empty secret")
)

const (
	frameMagic  = "P2K1"
	kindProbe   = 'K'
	kindData    = 'D'
	flagRequest = 1 << 0 // please acknowledge
	flagAck     = 1 << 1 // this is an acknowledgement
	// maxPending bounds the RTT sample table per path. Probes are cheap; a
	// leaking map is not.
	maxPending = 64
	// raceSeqBase starts the blind-punch seq space far away from the keepalive
	// one, so an ACK for a race probe can never be matched against a keepalive
	// timestamp.
	raceSeqBase = 1 << 24
	// unexploredGiveUp retires a candidate after this many unanswered probes.
	// Six seconds is longer than any NAT can legitimately take to open up.
	unexploredGiveUp = 6
)

// Transport is the one socket the session is allowed to use.
type Transport interface {
	Send(to netip.AddrPort, payload []byte) error
	Local() netip.AddrPort
	Inbound() <-chan udpio.Inbound
}

// refresher is implemented by transports that can re-learn the reflex address
// on the live socket. It is optional so tests can use a bare fake.
type refresher interface {
	Refresh(ctx context.Context, servers []netip.AddrPort) (natprobe.Profile, error)
}

// Config is the full session configuration. Durations that are left at zero
// take the tuned defaults.
type Config struct {
	ID   string
	Peer string

	// Secret authenticates signalling and derives the media key.
	Secret []byte
	// Sess is the relay session tag; derived from Secret and the peer pair.
	Sess [8]byte

	Transport Transport
	Signal    *signal.Client

	LocalCands []core.Candidate
	PeerCands  []core.Candidate

	// STUNServers enables the level-2 re-gather step.
	STUNServers []netip.AddrPort

	RelayAddr netip.AddrPort

	// Timings. Keepalive must stay well under the 30s NAT mapping timeout that
	// consumer routers use; 15s leaves room for one lost packet.
	Keepalive       time.Duration
	RelayKeepalive  time.Duration
	Consent         time.Duration
	DeadMisses      int
	PunchWindow     time.Duration
	PunchPacing     time.Duration
	LANGraceWindow  time.Duration
	RelayWarmWindow time.Duration
	ConnectTimeout  time.Duration
	// BackoffBase is the first recovery delay; it doubles up to 15s. Tests
	// shrink it so the whole ladder can be observed in milliseconds.
	BackoffBase time.Duration

	Arbiter core.ArbiterConfig

	// NoLAN disables the LAN-first race. It exists so a deployment can force
	// every session through the WAN path (diagnostics, or a LAN that is known to
	// filter peer-to-peer traffic), not as a tuning knob.
	NoLAN bool

	// OnEvent receives state transitions and path changes for logging.
	OnEvent func(Event)

	// Now is injectable for tests.
	Now func() time.Time
}

// Event is one line of the session log. The kernel records every transition
// here because a "random disconnect" bug is only diagnosable if the state
// machine left a trail.
type Event struct {
	At     time.Time `json:"at"`
	State  State     `json:"state,omitempty"`
	Path   string    `json:"path,omitempty"`
	Reason string    `json:"reason,omitempty"`
}

// PathInfo is the per-path view exposed in snapshots.
type PathInfo struct {
	ID      string  `json:"id"`
	Tier    string  `json:"tier"`
	Kind    string  `json:"kind"`
	SRTT    float64 `json:"srtt_ms"`
	Loss    float64 `json:"loss"`
	Samples int     `json:"samples"`
	Misses  int     `json:"misses"`
	Dead    bool    `json:"dead"`
	Active  bool    `json:"active"`
}

// Snapshot is the JSON-friendly state of a session.
type Snapshot struct {
	ID       string `json:"id"`
	Peer     string `json:"peer"`
	State    State  `json:"state"`
	Path     string `json:"path,omitempty"`
	PathKind string `json:"path_kind,omitempty"`
	Tier     string `json:"tier,omitempty"`
	Remote   string `json:"remote,omitempty"`
	Local    string `json:"local,omitempty"`

	SRTTms float64    `json:"srtt_ms"`
	Paths  []PathInfo `json:"paths"`

	Switches      int `json:"switches"`
	Recoveries    int `json:"recoveries"`
	RecoveryLevel int `json:"recovery_level"`
	RecoveryFails int `json:"recovery_fails"`
	PunchProbes   int `json:"punch_probes"`

	PacketsIn  uint64 `json:"packets_in"`
	PacketsOut uint64 `json:"packets_out"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
	RelayBytes uint64 `json:"relay_bytes"`

	UptimeSec float64 `json:"uptime_s"`
	Error     string  `json:"error,omitempty"`
}

type pathEntry struct {
	cand     core.Candidate
	kind     PathKind
	addr     netip.AddrPort
	lastRecv time.Time
	lastSent time.Time
	misses   int
	dead     bool

	probes    map[uint32]time.Time
	seq       uint32
	ackSeen   uint64
	probeSent uint64
	bytes     uint64
}

// Session is one peer-to-peer connection.
type Session struct {
	cfg    Config
	tr     Transport
	sig    *signal.Client
	cipher *secure.Cipher
	arb    *core.Arbiter

	paths  map[string]*pathEntry
	byAddr map[netip.AddrPort]string

	mu      sync.Mutex
	state   State
	curID   string
	sendTo  netip.AddrPort
	sendVia PathKind
	err     error

	data   chan []byte
	events chan Event

	counters struct {
		switches   atomic.Int64
		recoveries atomic.Int64
		punch      atomic.Int64
		pktsIn     atomic.Uint64
		pktsOut    atomic.Uint64
		bytesIn    atomic.Uint64
		bytesOut   atomic.Uint64
		relayBytes atomic.Uint64
	}

	recLevel     int
	recFails     int
	nextRecovery time.Time
	relayProbe   time.Time

	started time.Time
	now     func() time.Time
}

// New builds a session. It does not touch the network; Run does.
func New(cfg Config) (*Session, error) {
	if len(cfg.Secret) == 0 {
		return nil, ErrNoCredentials
	}
	if cfg.Transport == nil {
		return nil, errors.New("kernel: nil transport")
	}
	if cfg.Keepalive <= 0 {
		cfg.Keepalive = 15 * time.Second
	}
	if cfg.RelayKeepalive <= 0 {
		cfg.RelayKeepalive = 25 * time.Second
	}
	if cfg.Consent <= 0 {
		cfg.Consent = 5 * time.Second
	}
	if cfg.DeadMisses <= 0 {
		cfg.DeadMisses = 3
	}
	if cfg.PunchWindow <= 0 {
		cfg.PunchWindow = 1500 * time.Millisecond
	}
	if cfg.PunchPacing <= 0 {
		cfg.PunchPacing = 20 * time.Millisecond
	}
	if cfg.LANGraceWindow <= 0 {
		cfg.LANGraceWindow = 500 * time.Millisecond
	}
	if cfg.RelayWarmWindow <= 0 {
		cfg.RelayWarmWindow = 1200 * time.Millisecond
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if cfg.BackoffBase <= 0 {
		cfg.BackoffBase = time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// The label is order independent: both ends must derive the same key, and
	// "a dialling b" is the same session as "b accepting a".
	la, lb := cfg.ID, cfg.Peer
	if la > lb {
		la, lb = lb, la
	}
	cipher, err := secure.New(cfg.Secret, fmt.Sprintf("p2plink|%s|%s", la, lb))
	if err != nil {
		return nil, err
	}
	s := &Session{
		cfg:    cfg,
		tr:     cfg.Transport,
		sig:    cfg.Signal,
		cipher: cipher,
		arb:    core.NewArbiter(cfg.Arbiter),
		paths:  make(map[string]*pathEntry),
		byAddr: make(map[netip.AddrPort]string),
		state:  StateIdle,
		data:   make(chan []byte, 256),
		events: make(chan Event, 128),
		now:    cfg.Now,
	}
	return s, nil
}

// Recv is the inbound payload stream. Payloads are decrypted and deduplicated
// by the transport, so a consumer sees application bytes only.
func (s *Session) Recv() <-chan []byte { return s.data }

// Events is the session log stream. It is buffered and lossy: a stalled reader
// must never block the kernel.
func (s *Session) Events() <-chan Event { return s.events }

// State reports the current state.
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// Connected reports whether a path is currently usable.
func (s *Session) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendTo.IsValid()
}

// Send encrypts and transmits one payload on the active path.
func (s *Session) Send(b []byte) error {
	s.mu.Lock()
	to, via := s.sendTo, s.sendVia
	s.mu.Unlock()
	if !to.IsValid() {
		return ErrNotConnected
	}
	sealed := s.cipher.Seal(b)
	var frame []byte
	if via == PathRelay {
		frame = relay.Frame(s.cfg.Sess, relay.KindData, sealed)
	} else {
		frame = make([]byte, 0, 5+len(sealed))
		frame = append(frame, frameMagic...)
		frame = append(frame, kindData)
		frame = append(frame, sealed...)
	}
	if err := s.tr.Send(to, frame); err != nil {
		return err
	}
	s.counters.pktsOut.Add(1)
	s.counters.bytesOut.Add(uint64(len(b)))
	if via == PathRelay {
		s.counters.relayBytes.Add(uint64(len(b)))
	}
	return nil
}

// Run drives the session until ctx is done. It returns when the session is
// torn down, or immediately with ErrNoPath if no path could ever be built.
func (s *Session) Run(ctx context.Context) error {
	s.started = s.now()
	s.setState(StateGathering, "start")

	peer, syncDelay, err := s.gather(ctx)
	if err != nil {
		s.fail(err)
		return err
	}

	s.setState(StateChecking, fmt.Sprintf("%d peer candidates", len(peer)))
	if !s.connect(ctx, peer, syncDelay) {
		err := fmt.Errorf("%w: %d candidates raced", ErrNoPath, len(peer))
		s.fail(err)
		return err
	}
	s.loop(ctx)
	s.shutdown()
	return nil
}

// gather exchanges candidates and pre-warms the relay. Everything here is
// parallel in production (the relay registration is fire-and-forget) because
// first-frame latency is dominated by this phase.
func (s *Session) gather(ctx context.Context) ([]core.Candidate, time.Duration, error) {
	peer := append([]core.Candidate(nil), s.cfg.PeerCands...)
	var syncDelay time.Duration

	if s.sig != nil {
		got, err := s.sig.Announce(ctx, s.cfg.LocalCands)
		if err == nil {
			peer = append(peer, got...)
		} else if len(peer) == 0 {
			return nil, 0, err
		}
		if len(peer) > 0 {
			// The rendezvous RTT is the only clock both sides share before a
			// direct path exists; half of it is the DCUtR offset.
			syncDelay = s.sig.PunchSync(ctx, 400*time.Millisecond)
		}
		if rtt := s.sig.RTT(); rtt > 0 {
			s.setState(StateGathering, fmt.Sprintf("signal rtt %s", rtt.Round(time.Millisecond)))
		}
	}
	if s.relayEnabled() {
		// Pre-warm: one datagram now means the relay already knows this
		// endpoint when a direct path dies later.
		s.sendRelay(relay.KindRegister, nil)
	}
	peer = core.DedupCandidates(peer)
	core.SortCandidates(peer)
	if len(peer) == 0 && !s.relayEnabled() {
		return nil, 0, fmt.Errorf("%w: peer advertised no candidates", ErrNoPath)
	}
	s.cfg.PeerCands = peer
	return peer, syncDelay, nil
}

type probeGroup struct {
	cands   []core.Candidate
	pacing  time.Duration
	startAt time.Time
}

// connect races candidate groups and returns true as soon as any path answers.
// LAN candidates go first and with a much tighter pacing: on a local link a
// single packet is enough, and there is no NAT state to build up.
func (s *Session) connect(ctx context.Context, peer []core.Candidate, syncDelay time.Duration) bool {
	lan, wan := splitCandidates(peer)
	// The relay stays warm from the first packet, but it may not win a race that
	// a direct path could still win. Losing that bet shows up later as a
	// relay->direct switch, which is a visible glitch for no gain.
	warm := s.relayEnabled()

	if !s.cfg.NoLAN && len(lan) > 0 {
		groups := []probeGroup{{cands: lan, pacing: 5 * time.Millisecond, startAt: s.now()}}
		if id, ok := s.race(ctx, groups, warm, s.cfg.LANGraceWindow, false); ok {
			s.become(id, "lan first")
			return true
		}
	}

	var groups []probeGroup
	if len(wan) > 0 {
		start := s.now().Add(syncDelay)
		groups = append(groups, probeGroup{cands: wan, pacing: s.cfg.PunchPacing, startAt: start})
	}
	if len(groups) == 0 && !warm {
		return false
	}
	window := s.cfg.PunchWindow
	if window < s.cfg.RelayWarmWindow {
		window = s.cfg.RelayWarmWindow
	}
	// With no direct candidate at all the relay *is* the only path, so it is
	// allowed to win outright.
	allowRelay := len(wan) == 0
	if id, ok := s.race(ctx, groups, warm, window, allowRelay); ok {
		s.become(id, "race")
		return true
	}
	// Direct candidates had their full window and none answered. Take the relay
	// that has been registered all along: one RTT, no new handshake.
	if warm && len(wan) > 0 {
		if id, ok := s.race(ctx, nil, true, s.cfg.RelayWarmWindow, true); ok {
			s.become(id, "relay takeover")
			return true
		}
	}
	return false
}

func splitCandidates(in []core.Candidate) (lan, wan []core.Candidate) {
	for _, c := range in {
		switch c.Tier() {
		case core.TierLoopback, core.TierLAN:
			lan = append(lan, c)
		default:
			wan = append(wan, c)
		}
	}
	return lan, wan
}

// race sends probes for every group and returns the first path that answers.
// Senders are separate goroutines that only transmit; all state stays in the
// calling goroutine, which is what keeps this free of locks and races.
//
// allowRelay decides whether a relay frame may end the race. When it is false
// the relay still runs (registration has to be warm for the fallback to cost one
// RTT) but its packets are not treated as a win, so a direct path gets the whole
// window to prove itself.
func (s *Session) race(ctx context.Context, groups []probeGroup, relayWarm bool, window time.Duration, allowRelay bool) (string, bool) {
	for _, g := range groups {
		for _, c := range g.cands {
			s.addPath(c)
		}
	}
	if relayWarm {
		s.addRelayPath()
	}

	attempt, cancel := context.WithCancel(ctx)

	var wg sync.WaitGroup
	for _, g := range groups {
		wg.Add(1)
		go func(g probeGroup) {
			defer wg.Done()
			s.probeLoop(attempt, g)
		}(g)
	}
	if relayWarm {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.relayLoop(attempt)
		}()
	}
	// Cancel first, then wait: the senders only exit on cancellation, so the
	// order inside this defer is load-bearing.
	defer func() {
		cancel()
		wg.Wait()
	}()

	timer := time.NewTimer(window)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", false
		case in := <-s.tr.Inbound():
			id := s.onPacket(in)
			if id == "" {
				continue
			}
			if !allowRelay {
				if p, ok := s.paths[id]; ok && p.kind == PathRelay {
					continue
				}
			}
			return id, true
		case <-timer.C:
			return "", false
		}
	}
}

func (s *Session) probeLoop(ctx context.Context, g probeGroup) {
	if d := time.Until(g.startAt); d > 0 {
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
	}
	tick := time.NewTicker(g.pacing)
	defer tick.Stop()
	// Race probes live in their own seq space. They are fired from this
	// goroutine while onPacket runs in the caller's, so they are deliberately
	// NOT recorded in the per-path RTT table (that map is single-owner). Using a
	// high base keeps their ACKs from aliasing a keepalive sample.
	seq := uint32(raceSeqBase)
	for {
		for _, c := range g.cands {
			if ctx.Err() != nil {
				return
			}
			_ = s.tr.Send(c.Addr, probeFrame(seq, flagRequest))
			seq++
			s.counters.punch.Add(1)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// relayLoop keeps the relay registration fresh during a race. 200ms is fast
// enough that a relay path can win within the warm window, and cheap enough
// that it costs nothing on the wire.
func (s *Session) relayLoop(ctx context.Context) {
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		s.sendRelay(relay.KindRegister, nil)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Session) addPath(c core.Candidate) *pathEntry {
	if p, ok := s.paths[c.ID()]; ok {
		p.dead = false
		return p
	}
	// Two candidates can name the same endpoint (a host address and the reflex
	// address it maps to on a same-host or hairpinned setup). They are one path:
	// byAddr can only point at one entry, so the second would never see an ACK
	// and would look dead forever.
	if id, ok := s.byAddr[c.Addr]; ok {
		if p, ok := s.paths[id]; ok {
			return p
		}
	}
	p := &pathEntry{
		cand:   c,
		kind:   PathDirect,
		addr:   c.Addr,
		probes: make(map[uint32]time.Time),
	}
	if c.Type == core.TypeRelay {
		p.kind = PathRelay
	}
	s.paths[c.ID()] = p
	s.byAddr[c.Addr] = c.ID()
	s.arb.Add(core.NewPath(c, s.now()), s.now())
	return p
}

func (s *Session) relayPathID() string {
	return core.Candidate{Type: core.TypeRelay, Addr: s.cfg.RelayAddr}.ID()
}

func (s *Session) addRelayPath() {
	if !s.relayEnabled() {
		return
	}
	s.addPath(core.Candidate{Type: core.TypeRelay, Addr: s.cfg.RelayAddr, Source: "relay"})
}

func (s *Session) relayEnabled() bool { return s.cfg.RelayAddr.IsValid() }

func (s *Session) sendRelay(kind byte, payload []byte) {
	if !s.relayEnabled() {
		return
	}
	_ = s.tr.Send(s.cfg.RelayAddr, relay.Frame(s.cfg.Sess, kind, payload))
	s.counters.pktsOut.Add(1)
}

// ---------------------------------------------------------------------------
// Inbound
// ---------------------------------------------------------------------------

// onPacket classifies one datagram and returns the path id it belongs to, or
// "" when the sender is unknown. Returning the id is what lets race() and the
// recovery ladder treat "any packet" as liveness proof.
func (s *Session) onPacket(in udpio.Inbound) string {
	s.counters.pktsIn.Add(1)
	s.counters.bytesIn.Add(uint64(len(in.Payload)))

	if relay.Pending(in.Payload) {
		sess, kind, payload, ok := relay.Parse(in.Payload)
		if !ok || sess != s.cfg.Sess {
			return ""
		}
		id := s.relayPathID()
		p, ok := s.paths[id]
		if !ok {
			return ""
		}
		s.markRecv(p, in.At)
		switch kind {
		case relay.KindRegister:
			// Answer immediately: the peer may be recovering and using its
			// relay registration as the liveness probe.
			s.sendRelay(relay.KindAck, nil)
		case relay.KindProbe:
			s.sendRelay(relay.KindAck, nil)
		case relay.KindAck:
			if !s.relayProbe.IsZero() {
				s.observeRTT(p, in.At.Sub(s.relayProbe), in.At)
				s.relayProbe = time.Time{}
			}
		case relay.KindData:
			s.counters.relayBytes.Add(uint64(len(payload)))
			s.deliver(payload)
		}
		return id
	}

	if len(in.Payload) < 5 || string(in.Payload[:4]) != frameMagic {
		return ""
	}
	id, ok := s.byAddr[in.From]
	if !ok {
		return ""
	}
	p := s.paths[id]
	s.markRecv(p, in.At)
	switch in.Payload[4] {
	case kindProbe:
		seq, flags, ok := parseProbe(in.Payload[5:])
		if !ok {
			return id
		}
		if flags&flagAck != 0 {
			s.ackRTT(p, seq, in.At)
		}
		if flags&flagRequest != 0 {
			_ = s.tr.Send(p.addr, probeFrame(seq, flagAck))
			s.counters.pktsOut.Add(1)
		}
	case kindData:
		s.deliver(in.Payload[5:])
	default:
		return ""
	}
	return id
}

func (s *Session) deliver(sealed []byte) {
	plain, err := s.cipher.Open(sealed)
	if err != nil {
		// A packet that does not authenticate is either corruption or an
		// injection attempt. Neither is delivered.
		return
	}
	select {
	case s.data <- plain:
	default:
		// The application is not draining: dropping is correct, blocking would
		// stall every other path.
	}
}

func (s *Session) markRecv(p *pathEntry, at time.Time) {
	p.lastRecv = at
	p.misses = 0
	p.dead = false
	s.arb.Observe(p.cand.ID(), -1, at)
}

// samples reports how many RTT measurements a path has. An unmeasured path is
// never allowed to preempt a live one; it has to prove itself first.
func (s *Session) samples(id string) int {
	if p, ok := s.arb.Get(id); ok {
		return p.Samples
	}
	return 0
}

func (s *Session) observeRTT(p *pathEntry, rtt time.Duration, at time.Time) {
	ms := float64(rtt) / float64(time.Millisecond)
	p.ackSeen++
	s.arb.Observe(p.cand.ID(), ms, at)
}

func (s *Session) ackRTT(p *pathEntry, seq uint32, at time.Time) {
	sent, ok := p.probes[seq]
	if !ok {
		return
	}
	delete(p.probes, seq)
	// An ACK is a sample even when the clock cannot resolve the difference: the
	// Windows timer ticks in ~0.5ms steps, and a LAN round trip fits in one tick,
	// so requiring at.After(sent) silently drops real measurements.
	rtt := at.Sub(sent)
	if rtt < 0 {
		rtt = 0
	}
	s.observeRTT(p, rtt, at)
}

func (s *Session) sendProbe(p *pathEntry, at time.Time) {
	p.seq++
	seq := p.seq
	if len(p.probes) > maxPending {
		for k := range p.probes {
			delete(p.probes, k)
			break
		}
	}
	p.probes[seq] = at
	p.lastSent = at
	p.probeSent++
	if err := s.tr.Send(p.addr, probeFrame(seq, flagRequest)); err == nil {
		s.counters.pktsOut.Add(1)
	}
}

// ---------------------------------------------------------------------------
// Maintenance
// ---------------------------------------------------------------------------

func (s *Session) loop(ctx context.Context) {
	keep := time.NewTicker(s.cfg.Keepalive)
	defer keep.Stop()
	consent := time.NewTicker(s.cfg.Consent)
	defer consent.Stop()
	relayTick := time.NewTicker(s.cfg.RelayKeepalive)
	defer relayTick.Stop()
	tune := time.NewTicker(250 * time.Millisecond)
	defer tune.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case in := <-s.tr.Inbound():
			s.onPacket(in)
		case <-keep.C:
			s.keepaliveTick()
		case <-consent.C:
			s.consentTick()
		case <-relayTick.C:
			s.relayKeepaliveTick()
		case <-tune.C:
			s.tune(ctx)
		}
	}
}

// keepaliveTick is the single most important stability mechanism: it keeps the
// NAT mapping alive in both directions. Sending alone is not enough - if the
// peer's mapping expires, our packets are dropped silently - so every path gets
// a probe and a missing reply is counted.
func (s *Session) keepaliveTick() {
	now := s.now()
	for _, p := range s.paths {
		if p.kind == PathRelay {
			continue
		}
		s.sendProbe(p, now)
		if !p.lastRecv.IsZero() && now.Sub(p.lastRecv) >= s.cfg.Keepalive {
			p.misses++
			s.arb.Miss(p.cand.ID(), s.cfg.DeadMisses, now)
			if p.misses >= s.cfg.DeadMisses && !p.dead {
				p.dead = true
				s.emit(Event{At: now, State: s.State(), Path: p.cand.ID(), Reason: "keepalive missed"})
			}
		}
	}
}

// relayKeepaliveTick keeps the standby path warm at a lower rate. The relay is
// a fallback, not a media path, so 25s is enough to hold the registry entry.
func (s *Session) relayKeepaliveTick() {
	if !s.relayEnabled() {
		return
	}
	s.relayProbe = s.now()
	s.sendRelay(relay.KindRegister, nil)
	p, ok := s.paths[s.relayPathID()]
	if !ok {
		return
	}
	now := s.now()
	if !p.lastRecv.IsZero() && now.Sub(p.lastRecv) >= s.cfg.RelayKeepalive {
		p.misses++
		s.arb.Miss(p.cand.ID(), s.cfg.DeadMisses, now)
	}
}

// consentTick is the fast side-channel check of RFC 7675 in spirit: if the
// active path has been silent for three consent intervals, stop trusting it
// even though the slower keepalive counter has not expired yet.
func (s *Session) consentTick() {
	now := s.now()
	p, ok := s.paths[s.currentID()]
	if !ok {
		return
	}
	s.sendProbe(p, now)
	if p.lastRecv.IsZero() || now.Sub(p.lastRecv) <= 3*s.cfg.Consent {
		return
	}
	p.misses++
	s.arb.MarkDead(p.cand.ID())
	p.dead = true
	s.emit(Event{At: now, State: s.State(), Path: p.cand.ID(), Reason: "consent freshness failed"})
	// Try to move to a healthy path immediately; if none exists the tune tick
	// starts the recovery ladder.
	if best := s.bestHealthy(); best != nil {
		s.become(best.cand.ID(), "consent failover")
	}
}

func (s *Session) tune(ctx context.Context) {
	now := s.now()
	s.probeUnexplored(now)
	if p, reason := s.arb.Select(now); p != nil {
		s.become(p.Cand.ID(), reason)
	}
	if s.connectedHealthy() {
		return
	}
	if s.nextRecovery.IsZero() || !now.Before(s.nextRecovery) {
		s.recover(ctx, now)
	}
}

func (s *Session) connectedHealthy() bool {
	p, ok := s.paths[s.currentID()]
	return ok && !p.dead
}

func (s *Session) sendToValid() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sendTo.IsValid()
}

// probeUnexplored gives paths without RTT samples a chance to prove themselves.
// This is what lets a LAN path found after the initial race take over from a
// working WAN path: it must be measured before it can outrank anything.
//
// A path that never answers is retired instead of probed forever: candidate
// lists routinely contain addresses that are routable on paper and dead in
// practice (stale interface addresses, filtered ports), and one probe per
// second for the life of the session is real battery and bandwidth.
func (s *Session) probeUnexplored(now time.Time) {
	for _, p := range s.paths {
		if p.dead || p.cand.ID() == s.currentID() {
			continue
		}
		if s.samples(p.cand.ID()) > 0 {
			continue
		}
		if p.probeSent >= unexploredGiveUp && p.ackSeen == 0 {
			p.dead = true
			s.arb.MarkDead(p.cand.ID())
			s.emit(Event{At: now, Path: p.cand.ID(), Reason: "candidate never answered"})
			continue
		}
		if now.Sub(p.lastSent) < time.Second {
			continue
		}
		if p.kind == PathRelay {
			s.relayProbe = now
			s.sendRelay(relay.KindRegister, nil)
			continue
		}
		s.sendProbe(p, now)
	}
}

func (s *Session) bestHealthy() *pathEntry {
	var best *pathEntry
	for _, p := range s.paths {
		if p.dead || s.samples(p.cand.ID()) == 0 {
			continue
		}
		if best == nil || p.cand.Tier() < best.cand.Tier() {
			best = p
		}
	}
	return best
}

// ---------------------------------------------------------------------------
// Recovery ladder
// ---------------------------------------------------------------------------

// recover walks the three-level ladder. Each level is strictly more expensive
// than the previous one, and the ladder never skips: rebuilding a session when
// a re-punch would have worked costs the user a second of black screen.
func (s *Session) recover(ctx context.Context, now time.Time) {
	level := s.recLevel
	s.setState(StateRecovering, fmt.Sprintf("level %d", level+1))

	var ok bool
	switch level {
	case 0:
		ok = s.repunch(ctx)
	case 1:
		ok = s.regather(ctx)
	default:
		ok = s.rebuild(ctx)
	}

	if ok {
		s.recLevel = 0
		s.recFails = 0
		s.nextRecovery = time.Time{}
		s.counters.recoveries.Add(1)
		s.markConnected()
		s.emit(Event{At: now, State: s.State(), Reason: fmt.Sprintf("recovered at level %d", level+1)})
		return
	}

	s.recFails++
	if s.recLevel < 2 {
		s.recLevel++
	}
	s.counters.recoveries.Add(1)
	s.nextRecovery = now.Add(s.backoff(s.recFails))
	s.emit(Event{At: now, State: StateRecovering, Reason: fmt.Sprintf("level %d failed, retry in %s", level+1, s.backoff(s.recFails))})
	if s.recFails >= 5 {
		s.setState(StateDegraded, "recovery failing, retrying at max backoff")
	}
}

// backoff is base, 2x, 4x, 8x then 15s forever. The cap matters: a session that
// keeps retrying every 15s costs nothing, while exponential growth would mean a
// laptop that walked through a tunnel takes minutes to notice it is back.
func (s *Session) backoff(fails int) time.Duration {
	d := s.cfg.BackoffBase << uint(minInt(fails, 4))
	if d > 15*time.Second || d <= 0 {
		d = 15 * time.Second
	}
	return d
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// repunch is level 1: keep the 5-tuple, re-fire probes on the same socket. It
// costs one round trip and survives every failure mode except a changed mapping.
func (s *Session) repunch(ctx context.Context) bool {
	cands := s.directCands()
	if len(cands) == 0 {
		return false
	}
	groups := []probeGroup{{cands: cands, pacing: s.cfg.PunchPacing, startAt: s.now()}}
	// A re-punch on a live 5-tuple either answers in one RTT or the mapping is
	// gone. Waiting the full punch window would only delay the relay fallback.
	if id, ok := s.race(ctx, groups, false, 300*time.Millisecond, false); ok {
		s.become(id, "re-punch")
		return true
	}
	// Media back first, direct path later: the arbiter switches back as soon as a
	// direct probe answers again.
	return s.relayTakeover(ctx)
}

// regather is level 2: the ICE-restart equivalent. A new reflex address is
// learned on the live socket and published, then both sides punch again.
func (s *Session) regather(ctx context.Context) bool {
	if r, ok := s.tr.(refresher); ok && len(s.cfg.STUNServers) > 0 {
		ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		prof, err := r.Refresh(ctx, s.cfg.STUNServers)
		cancel()
		if err == nil && prof.Public.IsValid() {
			cand := core.Candidate{Type: core.TypeSrflx, Addr: prof.Public, Source: "refresh"}
			s.cfg.LocalCands = append(removeAddr(s.cfg.LocalCands, prof.Public), cand)
			if s.sig != nil {
				ctx2, cancel2 := context.WithTimeout(ctx, 1500*time.Millisecond)
				if peer, err := s.sig.Publish(ctx2, s.cfg.LocalCands, 1200*time.Millisecond); err == nil && len(peer) > 0 {
					s.cfg.PeerCands = core.DedupCandidates(append(peer, s.cfg.PeerCands...))
					for _, c := range s.cfg.PeerCands {
						if c.Tier() == core.TierDirect {
							s.addPath(c)
						}
					}
				}
				cancel2()
			}
		}
	}
	cands := s.directCands()
	if len(cands) == 0 {
		return s.relayTakeover(ctx)
	}
	groups := []probeGroup{{cands: cands, pacing: s.cfg.PunchPacing, startAt: s.now()}}
	id, ok := s.race(ctx, groups, s.relayEnabled(), s.cfg.PunchWindow, false)
	if ok {
		s.become(id, "re-gather")
		return true
	}
	return s.relayTakeover(ctx)
}

// rebuild is level 3: new epoch, re-register, relay first. The relay takeover
// is deliberate - when nothing else worked, a working relay beats a direct path
// that does not exist.
func (s *Session) rebuild(ctx context.Context) bool {
	if s.sig != nil {
		s.sig.SetEpoch(s.sig.Epoch() + 1)
		ctx2, cancel := context.WithTimeout(ctx, 2*time.Second)
		if peer, err := s.sig.Publish(ctx2, s.cfg.LocalCands, 1200*time.Millisecond); err == nil && len(peer) > 0 {
			s.cfg.PeerCands = peer
		}
		cancel()
	}
	if s.relayTakeover(ctx) {
		return true
	}
	cands := s.directCands()
	if len(cands) == 0 {
		return false
	}
	groups := []probeGroup{{cands: cands, pacing: s.cfg.PunchPacing, startAt: s.now()}}
	id, ok := s.race(ctx, groups, false, s.cfg.PunchWindow, false)
	if ok {
		s.become(id, "rebuild")
	}
	return ok
}

func (s *Session) relayTakeover(ctx context.Context) bool {
	if !s.relayEnabled() {
		return false
	}
	id, ok := s.race(ctx, nil, true, s.cfg.RelayWarmWindow, true)
	if ok {
		s.become(id, "relay takeover")
	}
	return ok
}

func (s *Session) directCands() []core.Candidate {
	out := make([]core.Candidate, 0, len(s.cfg.PeerCands))
	for _, c := range s.cfg.PeerCands {
		if c.Tier() != core.TierRelay {
			out = append(out, c)
		}
	}
	return out
}

func removeAddr(in []core.Candidate, ap netip.AddrPort) []core.Candidate {
	out := in[:0]
	for _, c := range in {
		if c.Addr == ap {
			continue
		}
		out = append(out, c)
	}
	return out
}

// ---------------------------------------------------------------------------
// State plumbing
// ---------------------------------------------------------------------------

func (s *Session) become(id, reason string) {
	p, ok := s.paths[id]
	if !ok {
		return
	}
	if id == s.currentID() {
		s.markConnected()
		return
	}
	s.mu.Lock()
	s.curID = id
	s.sendTo = p.addr
	s.sendVia = p.kind
	s.mu.Unlock()
	s.counters.switches.Add(1)
	if p.kind == PathRelay {
		s.setState(StateRelay, reason)
	} else {
		s.setState(StateDirect, reason)
	}
	s.emit(Event{At: s.now(), State: s.State(), Path: id, Reason: reason})
}

// markConnected republishes the current path into the send slot after a keeper
// event (recovery, failover) without counting another switch.
func (s *Session) markConnected() {
	p, ok := s.paths[s.currentID()]
	if !ok {
		return
	}
	p.dead = false
	s.mu.Lock()
	s.sendTo = p.addr
	s.sendVia = p.kind
	s.mu.Unlock()
	if p.kind == PathRelay {
		s.setState(StateRelay, "connected")
	} else {
		s.setState(StateDirect, "connected")
	}
}

func (s *Session) currentID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.curID
}

func (s *Session) setState(st State, reason string) {
	s.mu.Lock()
	prev := s.state
	s.state = st
	s.mu.Unlock()
	if prev != st {
		s.emit(Event{At: s.now(), State: st, Reason: reason})
	}
}

func (s *Session) fail(err error) {
	s.mu.Lock()
	s.state = StateFailed
	s.err = err
	s.sendTo = netip.AddrPort{}
	s.mu.Unlock()
	s.emit(Event{At: s.now(), State: StateFailed, Reason: err.Error()})
}

func (s *Session) shutdown() {
	s.mu.Lock()
	s.sendTo = netip.AddrPort{}
	s.mu.Unlock()
}

func (s *Session) emit(e Event) {
	if s.cfg.OnEvent != nil {
		s.cfg.OnEvent(e)
	}
	select {
	case s.events <- e:
	default:
	}
}

func probeFrame(seq uint32, flags byte) []byte {
	out := make([]byte, 0, 10)
	out = append(out, frameMagic...)
	out = append(out, kindProbe)
	var b [5]byte
	binary.BigEndian.PutUint32(b[0:4], seq)
	b[4] = flags
	return append(out, b[:]...)
}

func parseProbe(b []byte) (uint32, byte, bool) {
	if len(b) < 5 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(b[0:4]), b[4], true
}

// Snapshot reports the current state for logs, CLI output and the HTTP status
// endpoint.
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	snap := Snapshot{
		ID:       s.cfg.ID,
		Peer:     s.cfg.Peer,
		State:    s.state,
		Path:     s.curID,
		PathKind: string(s.sendVia),
		Remote:   s.sendTo.String(),
		Local:    s.tr.Local().String(),
		Switches: int(s.counters.switches.Load()),
	}
	cur := s.curID
	if s.err != nil {
		snap.Error = s.err.Error()
	}
	s.mu.Unlock()

	snap.Recoveries = int(s.counters.recoveries.Load())
	snap.RecoveryLevel = s.recLevel
	snap.RecoveryFails = s.recFails
	snap.PunchProbes = int(s.counters.punch.Load())
	snap.PacketsIn = s.counters.pktsIn.Load()
	snap.PacketsOut = s.counters.pktsOut.Load()
	snap.BytesIn = s.counters.bytesIn.Load()
	snap.BytesOut = s.counters.bytesOut.Load()
	snap.RelayBytes = s.counters.relayBytes.Load()
	if !s.started.IsZero() {
		snap.UptimeSec = time.Since(s.started).Seconds()
	}
	if p, ok := s.paths[cur]; ok {
		snap.Tier = p.cand.Tier().String()
	}
	paths := s.arb.Paths()
	snap.Paths = make([]PathInfo, 0, len(paths))
	for _, p := range paths {
		info := PathInfo{
			ID:      p.Cand.ID(),
			Tier:    p.Cand.Tier().String(),
			Kind:    string(PathDirect),
			SRTT:    p.SRTT,
			Loss:    p.Loss,
			Samples: p.Samples,
			Dead:    p.Dead,
			Active:  p.Cand.ID() == cur,
		}
		if p.Cand.Type == core.TypeRelay {
			info.Kind = string(PathRelay)
		}
		if e, ok := s.paths[p.Cand.ID()]; ok {
			info.Misses = e.misses
		}
		if p.Cand.ID() == cur && p.SRTT > 0 {
			snap.SRTTms = p.SRTT
		}
		snap.Paths = append(snap.Paths, info)
	}
	sort.SliceStable(snap.Paths, func(i, j int) bool {
		if snap.Paths[i].Tier != snap.Paths[j].Tier {
			return snap.Paths[i].Tier < snap.Paths[j].Tier
		}
		return snap.Paths[i].SRTT < snap.Paths[j].SRTT
	})
	return snap
}
