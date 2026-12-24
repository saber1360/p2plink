// Package signal is the signalling plane of p2plink: a small UDP rendezvous
// service that exchanges candidate lists between two peers and carries the
// punch-synchronisation "go" message.
//
// Three properties matter more than the message format:
//
//   - idempotency: every message carries a nonce, and repeats are dropped, so a
//     retransmitted registration can never flap a peer's view of us;
//   - ordering: every session has an epoch, and anything from an older epoch is
//     refused, so a stale packet from a previous session cannot resurrect it;
//   - authentication: with a shared secret set, every message is HMAC signed,
//     which is what stops a third party from injecting candidates and steering
//     the connection through itself.
package signal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/saber1360/p2plink/internal/core"
)

// Message types.
const (
	TypeRegister = "reg"
	TypePeer     = "peer"
	TypeGo       = "go"
	TypeAck      = "ack"
)

// Msg is the wire envelope. One struct keeps the HMAC canonicalisation in a
// single place; a union of structs would invite a signature that covers fewer
// fields than the handler trusts.
type Msg struct {
	Type  string           `json:"t"`
	ID    string           `json:"id"`
	Peer  string           `json:"p,omitempty"`
	Epoch uint64           `json:"e,omitempty"`
	Nonce string           `json:"n,omitempty"`
	TS    int64            `json:"ts,omitempty"`
	Cands []core.Candidate `json:"c,omitempty"`
	Err   string           `json:"err,omitempty"`
	Sig   string           `json:"s,omitempty"`
}

// canonical builds the signed byte string. Candidate order is normalised so
// that two peers describing the same set produce the same signature.
func (m Msg) canonical() []byte {
	ids := make([]string, 0, len(m.Cands))
	for _, c := range m.Cands {
		ids = append(ids, c.ID())
	}
	sort.Strings(ids)
	parts := []string{
		m.Type, m.ID, m.Peer,
		fmt.Sprintf("%d", m.Epoch),
		m.Nonce,
		fmt.Sprintf("%d", m.TS),
		strings.Join(ids, ","),
		m.Err,
	}
	return []byte(strings.Join(parts, "|"))
}

func sign(secret []byte, m Msg) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(m.canonical())
	return hex.EncodeToString(mac.Sum(nil))
}

func verify(secret []byte, m Msg) bool {
	if len(secret) == 0 {
		return true
	}
	got, err := hex.DecodeString(m.Sig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(m.canonical())
	return hmac.Equal(got, mac.Sum(nil))
}

func newNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// Server is the rendezvous service.
type Server struct {
	conn   *net.UDPConn
	secret []byte

	mu    sync.Mutex
	peers map[string]*peerEntry
	seen  map[string]time.Time
	rate  map[netip.Addr]*bucket

	pktsIn  uint64
	pktsOut uint64
	dropped uint64
	replays uint64
	badSig  uint64
}

type peerEntry struct {
	addr  netip.AddrPort
	epoch uint64
	cands []core.Candidate
	seen  time.Time
}

type bucket struct {
	window time.Time
	count  int
}

// NewServer binds the signalling port.
func NewServer(port int, secret []byte) (*Server, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, fmt.Errorf("signal: listen: %w", err)
	}
	return NewServerConn(conn, secret), nil
}

// NewServerConn wraps an existing socket, for tests.
func NewServerConn(conn *net.UDPConn, secret []byte) *Server {
	return &Server{
		conn:   conn,
		secret: secret,
		peers:  make(map[string]*peerEntry),
		seen:   make(map[string]time.Time),
		rate:   make(map[netip.Addr]*bucket),
	}
}

// LocalAddr reports the bound address.
func (s *Server) LocalAddr() netip.AddrPort {
	ua, ok := s.conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ip, _ := netip.AddrFromSlice(ua.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
}

// Serve runs until the socket is closed.
func (s *Server) Serve() error {
	buf := make([]byte, 32<<10)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		s.handle(buf[:n], from)
	}
}

// Close releases the socket.
func (s *Server) Close() error { return s.conn.Close() }

// Stats reports counters for the HTTP status endpoint.
func (s *Server) Stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"peers":   len(s.peers),
		"pkts_in": s.pktsIn, "pkts_out": s.pktsOut,
		"dropped": s.dropped, "replays": s.replays, "bad_sig": s.badSig,
	}
}

func (s *Server) handle(raw []byte, from netip.AddrPort) {
	var m Msg
	if err := json.Unmarshal(raw, &m); err != nil {
		return
	}
	if !verify(s.secret, m) {
		s.mu.Lock()
		s.badSig++
		s.mu.Unlock()
		return
	}
	if !s.allow(from.Addr()) {
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.pktsIn++
	key := m.ID + "|" + m.Nonce
	if _, dup := s.seen[key]; dup {
		s.replays++
		s.mu.Unlock()
		return
	}
	if m.Nonce != "" {
		s.seen[key] = now
	}
	if len(s.seen) > 8192 {
		for k, t := range s.seen {
			if now.Sub(t) > 2*time.Minute {
				delete(s.seen, k)
			}
		}
	}
	s.mu.Unlock()

	switch m.Type {
	case TypeRegister:
		s.handleRegister(m, from, now)
	case TypeGo:
		s.handleGo(m)
	default:
		s.reply(from, Msg{Type: TypeAck, ID: m.ID, Peer: m.Peer, Err: "unknown type"})
	}
}

func (s *Server) handleRegister(m Msg, from netip.AddrPort, now time.Time) {
	s.mu.Lock()
	st, ok := s.peers[m.ID]
	if ok && m.Epoch < st.epoch {
		s.mu.Unlock()
		s.reply(from, Msg{Type: TypeAck, ID: m.ID, Peer: m.Peer, Err: "stale epoch"})
		return
	}
	if !ok {
		st = &peerEntry{}
		s.peers[m.ID] = st
	}
	st.addr = from
	st.epoch = m.Epoch
	st.cands = append([]core.Candidate(nil), m.Cands...)
	st.seen = now
	var peerCands []core.Candidate
	var peerEpoch uint64
	if p, ok := s.peers[m.Peer]; ok && m.Peer != "" && now.Sub(p.seen) < 3*time.Minute {
		peerCands = append([]core.Candidate(nil), p.cands...)
		peerEpoch = p.epoch
	}
	peerAddr := netip.AddrPort{}
	if p, ok := s.peers[m.Peer]; ok {
		peerAddr = p.addr
	}
	selfEpoch := st.epoch
	selfCands := append([]core.Candidate(nil), st.cands...)
	s.mu.Unlock()

	// Answer the caller with whatever we know about the peer. An empty list is
	// a valid answer: it means "registered, but the peer is not here yet".
	resp := Msg{Type: TypePeer, ID: m.ID, Peer: m.Peer, Epoch: peerEpoch, Cands: peerCands}
	if m.Peer == "" {
		resp = Msg{Type: TypeAck, ID: m.ID}
	}
	s.reply(from, resp)

	// Push our fresh candidates to the peer so it does not have to wait for its
	// next poll. This is what makes a re-gather visible in one RTT instead of
	// one refresh interval.
	if peerAddr.IsValid() && len(selfCands) > 0 {
		s.reply(peerAddr, Msg{Type: TypePeer, ID: m.Peer, Peer: m.ID, Epoch: selfEpoch, Cands: selfCands})
	}
}

func (s *Server) handleGo(m Msg) {
	s.mu.Lock()
	p, ok := s.peers[m.Peer]
	var addr netip.AddrPort
	if ok {
		addr = p.addr
	}
	s.mu.Unlock()
	if !ok || !addr.IsValid() {
		return
	}
	out := Msg{Type: TypeGo, ID: m.ID, Peer: m.Peer, Epoch: m.Epoch, Nonce: newNonce(), TS: m.TS}
	s.reply(addr, out)
}

func (s *Server) allow(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	b, ok := s.rate[ip]
	if !ok || now.Sub(b.window) > time.Second {
		s.rate[ip] = &bucket{window: now, count: 1}
		return true
	}
	b.count++
	return b.count <= 40
}

func (s *Server) reply(to netip.AddrPort, m Msg) {
	m.Nonce = newNonce()
	m.TS = time.Now().UnixMilli()
	if len(s.secret) > 0 {
		m.Sig = sign(s.secret, m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return
	}
	if _, err := s.conn.WriteToUDPAddrPort(b, to); err != nil {
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.pktsOut++
	s.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

// ErrNoPeer means the rendezvous worked but the peer never showed up.
var ErrNoPeer = errors.New("signal: peer did not register")

// Client is the symmetric per-peer signalling endpoint.
type Client struct {
	conn   *net.UDPConn
	server netip.AddrPort
	id     string
	peer   string
	epoch  uint64
	secret []byte

	mu     sync.Mutex
	rtt    time.Duration
	peerEp uint64
}

// NewClient binds an ephemeral signalling socket.
func NewClient(server netip.AddrPort, id, peer string, epoch uint64, secret []byte) (*Client, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("signal: client socket: %w", err)
	}
	return &Client{conn: conn, server: server, id: id, peer: peer, epoch: epoch, secret: secret}, nil
}

// Close releases the client socket.
func (c *Client) Close() error { return c.conn.Close() }

// RTT is the last measured round trip to the rendezvous server.
func (c *Client) RTT() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rtt
}

// Epoch is the current session epoch.
func (c *Client) Epoch() uint64 { return c.epoch }

// SetEpoch bumps the session epoch; older messages are refused by the server.
func (c *Client) SetEpoch(e uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch = e
}

func (c *Client) epochNow() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epoch
}

func (c *Client) send(m Msg) error {
	m.Nonce = newNonce()
	if m.TS == 0 {
		m.TS = time.Now().UnixMilli()
	}
	if len(c.secret) > 0 {
		m.Sig = sign(c.secret, m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = c.conn.WriteToUDPAddrPort(b, c.server)
	return err
}

// read waits for one message, bounded by deadline.
func (c *Client) read(deadline time.Time) (Msg, bool) {
	buf := make([]byte, 32<<10)
	if err := c.conn.SetReadDeadline(deadline); err != nil {
		return Msg{}, false
	}
	for {
		n, _, err := c.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return Msg{}, false
		}
		var m Msg
		if err := json.Unmarshal(buf[:n], &m); err != nil {
			continue
		}
		if !verify(c.secret, m) {
			continue
		}
		return m, true
	}
}

// Announce registers our candidates and returns the peer's, retrying until the
// peer appears. Retrying is what makes "who dials first" irrelevant.
func (c *Client) Announce(ctx context.Context, cands []core.Candidate) ([]core.Candidate, error) {
	handle := func(m Msg) ([]core.Candidate, bool) {
		if m.Type != TypePeer {
			return nil, false
		}
		c.mu.Lock()
		c.peerEp = m.Epoch
		c.mu.Unlock()
		if len(m.Cands) == 0 {
			return nil, false
		}
		return m.Cands, true
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := time.Now()
		if err := c.send(Msg{Type: TypeRegister, ID: c.id, Peer: c.peer, Epoch: c.epochNow(), Cands: cands}); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(400 * time.Millisecond)
		for {
			m, ok := c.read(deadline)
			if !ok {
				break
			}
			c.observeRTT(start)
			if got, ok := handle(m); ok {
				return got, nil
			}
		}
		// Backoff is deliberately short: first frame latency is felt by the
		// user, and a rendezvous retry costs one UDP packet.
		if !sleepCtx(ctx, 200*time.Millisecond) {
			return nil, ctx.Err()
		}
	}
}

// Publish sends a one-shot candidate refresh (used by the level-2 recovery).
func (c *Client) Publish(ctx context.Context, cands []core.Candidate, wait time.Duration) ([]core.Candidate, error) {
	if err := c.send(Msg{Type: TypeRegister, ID: c.id, Peer: c.peer, Epoch: c.epochNow(), Cands: cands}); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		m, ok := c.read(deadline)
		if !ok {
			return nil, ErrNoPeer
		}
		if m.Type == TypePeer {
			return m.Cands, nil
		}
	}
}

// PunchSync tells the peer "I am about to punch" and waits for its own go. The
// returned delay is what each side waits before the first probe, so both stop
// probing at the same instant instead of 100ms apart.
func (c *Client) PunchSync(ctx context.Context, window time.Duration) time.Duration {
	start := time.Now()
	_ = c.send(Msg{Type: TypeGo, ID: c.id, Peer: c.peer, Epoch: c.epochNow()})
	deadline := time.Now().Add(window)
	for {
		m, ok := c.read(deadline)
		if !ok {
			break
		}
		c.observeRTT(start)
		if m.Type == TypeGo {
			return c.RTT() / 2
		}
	}
	// No answer: punch anyway. A one-sided punch still opens the local mapping,
	// and the peer's probes arrive as soon as it starts.
	return 0
}

func (c *Client) observeRTT(sent time.Time) {
	c.mu.Lock()
	if rtt := time.Since(sent); rtt > 0 && rtt < 5*time.Second {
		if c.rtt == 0 {
			c.rtt = rtt
		} else {
			c.rtt = (c.rtt*3 + rtt) / 4
		}
	}
	c.mu.Unlock()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
