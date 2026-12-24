package kernel

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/saber1360/p2plink/internal/core"
	"github.com/saber1360/p2plink/internal/relay"
	"github.com/saber1360/p2plink/internal/udpio"
)

func loopback(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

// Two processes on one machine are a LAN. The kernel must take the loopback
// path, with no STUN, no punch and no relay involved.
func TestLANPathCarriesDataImmediately(t *testing.T) {
	sockA, err := udpio.Listen(0)
	if err != nil {
		t.Fatalf("socket a: %v", err)
	}
	defer sockA.Close()
	sockA.Start()
	sockB, err := udpio.Listen(0)
	if err != nil {
		t.Fatalf("socket b: %v", err)
	}
	defer sockB.Close()
	sockB.Start()

	secret := []byte("lan-secret")
	sess := relay.SessionTag(secret, "a", "b")
	cfgA := Config{
		ID: "a", Peer: "b", Secret: secret, Sess: sess, Transport: sockA,
		LocalCands: []core.Candidate{{Type: core.TypeHost, Addr: loopback(sockA.Local().Port())}},
		PeerCands:  []core.Candidate{{Type: core.TypeHost, Addr: loopback(sockB.Local().Port())}},
		Keepalive:  time.Second, Consent: 500 * time.Millisecond,
	}
	cfgB := cfgA
	cfgB.ID, cfgB.Peer = "b", "a"
	cfgB.Transport = sockB
	cfgB.LocalCands = []core.Candidate{{Type: core.TypeHost, Addr: loopback(sockB.Local().Port())}}
	cfgB.PeerCands = []core.Candidate{{Type: core.TypeHost, Addr: loopback(sockA.Local().Port())}}

	sa, err := New(cfgA)
	if err != nil {
		t.Fatalf("session a: %v", err)
	}
	sb, err := New(cfgB)
	if err != nil {
		t.Fatalf("session b: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sa.Run(ctx) }()
	go func() { _ = sb.Run(ctx) }()

	waitConnected(t, 2*time.Second, sa, sb)
	snap := sa.Snapshot()
	if snap.Tier != core.TierLoopback.String() {
		t.Fatalf("tier = %q, want loopback", snap.Tier)
	}
	if snap.State != StateDirect {
		t.Fatalf("state = %s", snap.State)
	}
	expectData(t, sa, sb, "lan-hello", time.Second)
	expectData(t, sb, sa, "lan-ack", time.Second)

	// LAN paths must never fall back to the relay, even if one is configured.
	if snap.RelayBytes != 0 {
		t.Fatalf("relay carried %d bytes on a LAN path", snap.RelayBytes)
	}
}

// With no reachable direct candidate the relay is the only path, and the
// session must say so instead of pretending it has a direct connection.
func TestRelayPathWhenNoDirectCandidate(t *testing.T) {
	srv, err := relay.NewServer(0)
	if err != nil {
		t.Fatalf("relay server: %v", err)
	}
	defer srv.Close()
	go func() { _ = srv.Serve() }()
	relayAddr := loopback(srv.LocalAddr().Port())

	sockA, err := udpio.Listen(0)
	if err != nil {
		t.Fatalf("socket a: %v", err)
	}
	defer sockA.Close()
	sockA.Start()
	sockB, err := udpio.Listen(0)
	if err != nil {
		t.Fatalf("socket b: %v", err)
	}
	defer sockB.Close()
	sockB.Start()

	secret := []byte("relay-secret")
	sess := relay.SessionTag(secret, "a", "b")
	base := Config{
		ID: "a", Peer: "b", Secret: secret, Sess: sess, Transport: sockA,
		RelayAddr: relayAddr, RelayKeepalive: 300 * time.Millisecond,
		Keepalive: 300 * time.Millisecond, Consent: 200 * time.Millisecond,
		RelayWarmWindow: 1500 * time.Millisecond,
		LocalCands:      []core.Candidate{{Type: core.TypeHost, Addr: loopback(sockA.Local().Port())}},
	}
	cfgA := base
	cfgB := base
	cfgB.ID, cfgB.Peer = "b", "a"
	cfgB.Transport = sockB
	cfgB.LocalCands = []core.Candidate{{Type: core.TypeHost, Addr: loopback(sockB.Local().Port())}}

	sa, err := New(cfgA)
	if err != nil {
		t.Fatalf("session a: %v", err)
	}
	sb, err := New(cfgB)
	if err != nil {
		t.Fatalf("session b: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = sa.Run(ctx) }()
	go func() { _ = sb.Run(ctx) }()

	waitConnected(t, 3*time.Second, sa, sb)
	if st := sa.State(); st != StateRelay {
		t.Fatalf("state = %s, want %s", st, StateRelay)
	}
	expectData(t, sa, sb, "through-the-relay", 2*time.Second)
	expectData(t, sb, sa, "and-back", 2*time.Second)
	if snap := sa.Snapshot(); snap.RelayBytes == 0 {
		t.Fatal("relay byte counter did not move")
	}
}
