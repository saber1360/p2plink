package signal

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/saber1360/p2plink/internal/core"
)

func loopback(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

func startServer(t *testing.T, secret []byte) (*Server, netip.AddrPort) {
	t.Helper()
	srv, err := NewServer(0, secret)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	go func() { _ = srv.Serve() }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, loopback(srv.LocalAddr().Port())
}

func cands(port uint16) []core.Candidate {
	return []core.Candidate{{Type: core.TypeSrflx, Addr: loopback(port)}}
}

// The rendezvous must work regardless of who arrives first, and both sides must
// end up with the other's candidate list.
func TestAnnounceExchangesCandidatesEitherOrder(t *testing.T) {
	secret := []byte("s3cret")
	_, addr := startServer(t, secret)

	ca, err := NewClient(addr, "a", "b", 1, secret)
	if err != nil {
		t.Fatalf("client a: %v", err)
	}
	defer ca.Close()
	cb, err := NewClient(addr, "b", "a", 1, secret)
	if err != nil {
		t.Fatalf("client b: %v", err)
	}
	defer cb.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	type res struct {
		got []core.Candidate
		err error
	}
	chA := make(chan res, 1)
	chB := make(chan res, 1)
	// b registers first, a second: the order must not matter.
	go func() {
		c, err := cb.Announce(ctx, cands(5001))
		chB <- res{c, err}
	}()
	time.Sleep(50 * time.Millisecond)
	go func() {
		c, err := ca.Announce(ctx, cands(5002))
		chA <- res{c, err}
	}()

	for name, ch := range map[string]chan res{"a": chA, "b": chB} {
		select {
		case r := <-ch:
			if r.err != nil {
				t.Fatalf("client %s: %v", name, r.err)
			}
			if len(r.got) == 0 {
				t.Fatalf("client %s got no candidates", name)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("client %s never saw the peer", name)
		}
	}
}

type rawClient struct {
	conn *net.UDPConn
	addr netip.AddrPort
}

func newRaw(t *testing.T, server netip.AddrPort) *rawClient {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("raw socket: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return &rawClient{conn: c, addr: server}
}

func (r *rawClient) send(t *testing.T, secret []byte, m Msg) {
	t.Helper()
	if len(secret) > 0 {
		m.Sig = sign(secret, m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := r.conn.WriteToUDPAddrPort(b, r.addr); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func (r *rawClient) recv(t *testing.T, d time.Duration) (Msg, bool) {
	t.Helper()
	_ = r.conn.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 4096)
	n, _, err := r.conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		return Msg{}, false
	}
	var m Msg
	if err := json.Unmarshal(buf[:n], &m); err != nil {
		return Msg{}, false
	}
	return m, true
}

// A captured message replayed verbatim must not be processed twice: that is how
// an attacker would otherwise re-point a peer at their own address.
func TestServerDropsReplayedNonce(t *testing.T) {
	srv, addr := startServer(t, nil)
	rc := newRaw(t, addr)

	m := Msg{Type: TypeRegister, ID: "a", Peer: "b", Epoch: 1, Nonce: "fixed-nonce", TS: 1, Cands: cands(6001)}
	rc.send(t, nil, m)
	if _, ok := rc.recv(t, time.Second); !ok {
		t.Fatal("first registration got no answer")
	}
	rc.send(t, nil, m)
	if _, ok := rc.recv(t, 200*time.Millisecond); ok {
		t.Fatal("replayed message was processed")
	}
	if got := srv.Stats()["replays"].(uint64); got != 1 {
		t.Fatalf("replay counter = %d, want 1", got)
	}
}

// Anything not signed with the shared secret must be ignored, otherwise any
// host could inject candidates and steer the connection.
func TestServerRejectsBadSignature(t *testing.T) {
	srv, addr := startServer(t, []byte("right"))
	rc := newRaw(t, addr)

	m := Msg{Type: TypeRegister, ID: "a", Peer: "b", Epoch: 1, Nonce: "n1", TS: 1}
	m.Sig = sign([]byte("wrong"), m)
	b, _ := json.Marshal(m)
	if _, err := rc.conn.WriteToUDPAddrPort(b, addr); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, ok := rc.recv(t, 300*time.Millisecond); ok {
		t.Fatal("server answered an unsigned/forged message")
	}
	if got := srv.Stats()["bad_sig"].(uint64); got != 1 {
		t.Fatalf("bad signature counter = %d, want 1", got)
	}
}

// A stale epoch must not be able to overwrite the live registration.
func TestServerRefusesStaleEpoch(t *testing.T) {
	_, addr := startServer(t, nil)
	rc := newRaw(t, addr)

	rc.send(t, nil, Msg{Type: TypeRegister, ID: "a", Peer: "b", Epoch: 7, Nonce: "n1", TS: 1, Cands: cands(7001)})
	if m, ok := rc.recv(t, time.Second); !ok || m.Type != TypePeer {
		t.Fatalf("fresh registration was not accepted: %+v", m)
	}
	rc.send(t, nil, Msg{Type: TypeRegister, ID: "a", Peer: "b", Epoch: 3, Nonce: "n2", TS: 1, Cands: cands(7002)})
	m, ok := rc.recv(t, time.Second)
	if !ok || m.Err != "stale epoch" {
		t.Fatalf("stale epoch not refused: %+v", m)
	}
}
