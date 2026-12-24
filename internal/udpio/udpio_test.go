package udpio

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/saber1360/p2plink/internal/stunx"
)

func loopback(port uint16) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
}

func startSTUN(t *testing.T) netip.AddrPort {
	t.Helper()
	srv, err := stunx.ListenServer("127.0.0.1:0")
	if err != nil {
		t.Fatalf("stun server: %v", err)
	}
	go srv.Serve()
	t.Cleanup(srv.Close)
	return loopback(srv.Addrs()[0].Port())
}

// The reflex address must be learned on the very socket that will carry media.
// A mismatch here is the classic "punched a hole nobody reads" bug.
func TestBindingUsesTheSameSocket(t *testing.T) {
	server := startSTUN(t)
	sock, err := Listen(0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer sock.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := sock.Binding(ctx, server, false, false)
	if err != nil {
		t.Fatalf("binding: %v", err)
	}
	if !res.Mapped.IsValid() {
		t.Fatal("no mapped address")
	}
	if res.Mapped.Port() != sock.Local().Port() {
		t.Fatalf("mapped port %d != socket port %d", res.Mapped.Port(), sock.Local().Port())
	}
	// Loopback RTT can legitimately be 0 on Windows' coarse timer, so the check
	// is "never negative" rather than "strictly positive".
	if res.RTT < 0 {
		t.Fatalf("RTT was negative: %s", res.RTT)
	}
}

// Binding has to keep working after the read loop starts: level-2 recovery
// re-learns the reflex address on a live session.
func TestBindingAfterStart(t *testing.T) {
	server := startSTUN(t)
	sock, err := Listen(0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer sock.Close()
	sock.Start()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := sock.Binding(ctx, server, false, false); err != nil {
		t.Fatalf("binding after start: %v", err)
	}
	prof, err := sock.Refresh(ctx, []netip.AddrPort{server})
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if !prof.Public.IsValid() {
		t.Fatal("refresh returned no public address")
	}
}

// STUN responses must not leak into the session stream, and session payloads
// must arrive intact.
func TestSTUNIsDemultiplexedFromSessionTraffic(t *testing.T) {
	server := startSTUN(t)
	a, err := Listen(0)
	if err != nil {
		t.Fatalf("a: %v", err)
	}
	defer a.Close()
	b, err := Listen(0)
	if err != nil {
		t.Fatalf("b: %v", err)
	}
	defer b.Close()
	a.Start()
	b.Start()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := a.Binding(ctx, server, false, false); err != nil {
		t.Fatalf("binding: %v", err)
	}

	payload := []byte("hello-over-udp")
	if err := a.Send(loopback(b.Local().Port()), payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	select {
	case in := <-b.Inbound():
		if string(in.Payload) != string(payload) {
			t.Fatalf("payload = %q", in.Payload)
		}
		if in.From.Port() != a.Local().Port() {
			t.Fatalf("source port = %d, want %d", in.From.Port(), a.Local().Port())
		}
	case <-time.After(time.Second):
		t.Fatal("payload not delivered")
	}
	select {
	case in := <-b.Inbound():
		t.Fatalf("unexpected extra packet: %q", in.Payload)
	case <-time.After(100 * time.Millisecond):
	}

	last := b.LastRecv(loopback(a.Local().Port()))
	if last.IsZero() {
		t.Fatal("last-recv was not recorded")
	}
	pktsIn, pktsOut, bytesIn, bytesOut, _ := b.Counters()
	if pktsIn == 0 || pktsOut != 0 || bytesIn == 0 || bytesOut != 0 {
		t.Fatalf("counters look wrong: in=%d/%d out=%d/%d", pktsIn, bytesIn, pktsOut, bytesOut)
	}
}
