package relay

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func dial(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func localAddr(t *testing.T, c *net.UDPConn) netip.AddrPort {
	t.Helper()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatal("not a UDP address")
	}
	ip, _ := netip.AddrFromSlice(ua.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
}

func recvFrame(t *testing.T, c *net.UDPConn, d time.Duration) (byte, []byte, bool) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 2048)
	n, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return 0, nil, false
	}
	_, kind, payload, ok := Parse(buf[:n])
	return kind, payload, ok
}

// recvData skips registration frames, which the relay forwards by design: a
// peer registering is itself useful liveness information.
func recvData(t *testing.T, c *net.UDPConn, d time.Duration) (byte, []byte, bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		kind, payload, ok := recvFrame(t, c, time.Until(deadline))
		if !ok {
			return 0, nil, false
		}
		if kind == KindData {
			return kind, payload, true
		}
	}
	return 0, nil, false
}

// Both directions must be forwarded once each endpoint has registered, and the
// payload must survive untouched: the relay is not allowed to rewrite media.
func TestRelayForwardsBothDirections(t *testing.T) {
	srv, err := NewServer(0)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srv.LocalAddr().Port())

	a, b := dial(t), dial(t)
	sess := SessionTag([]byte("k"), "a", "b")

	if _, err := a.WriteToUDPAddrPort(Frame(sess, KindRegister, nil), to); err != nil {
		t.Fatalf("a register: %v", err)
	}
	if _, err := b.WriteToUDPAddrPort(Frame(sess, KindRegister, nil), to); err != nil {
		t.Fatalf("b register: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	if _, err := a.WriteToUDPAddrPort(Frame(sess, KindData, []byte("payload-a")), to); err != nil {
		t.Fatalf("a data: %v", err)
	}
	kind, payload, ok := recvData(t, b, time.Second)
	if !ok || kind != KindData || string(payload) != "payload-a" {
		t.Fatalf("b got kind=%d payload=%q ok=%v", kind, payload, ok)
	}

	if _, err := b.WriteToUDPAddrPort(Frame(sess, KindData, []byte("payload-b")), to); err != nil {
		t.Fatalf("b data: %v", err)
	}
	kind, payload, ok = recvData(t, a, time.Second)
	if !ok || kind != KindData || string(payload) != "payload-b" {
		t.Fatalf("a got kind=%d payload=%q ok=%v", kind, payload, ok)
	}

	// A probe must be forwarded as a probe, so the peer can answer without
	// mistaking it for media.
	if _, err := a.WriteToUDPAddrPort(Frame(sess, KindProbe, nil), to); err != nil {
		t.Fatalf("a probe: %v", err)
	}
	var probeKind byte
	var probeOK bool
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		kind, _, ok := recvFrame(t, b, time.Until(deadline))
		if !ok {
			break
		}
		if kind == KindProbe {
			probeKind, probeOK = kind, true
			break
		}
	}
	if !probeOK || probeKind != KindProbe {
		t.Fatalf("probe not forwarded (kind=%d ok=%v)", probeKind, probeOK)
	}

	stats := srv.Stats()
	if stats["frames_out"].(uint64) < 3 {
		t.Fatalf("frames_out = %v", stats["frames_out"])
	}
	if got := stats["sessions"].(int); got != 1 {
		t.Fatalf("sessions = %d, want 1", got)
	}
}

// A frame for a session nobody else joined must be dropped, not broadcast.
func TestRelayDropsUnknownPeer(t *testing.T) {
	srv, err := NewServer(0)
	if err != nil {
		t.Fatalf("server: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer srv.Close()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), srv.LocalAddr().Port())

	a := dial(t)
	sess := SessionTag([]byte("k"), "x", "y")
	if _, err := a.WriteToUDPAddrPort(Frame(sess, KindRegister, nil), to); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := a.WriteToUDPAddrPort(Frame(sess, KindData, []byte("nowhere")), to); err != nil {
		t.Fatalf("data: %v", err)
	}
	if _, _, ok := recvFrame(t, a, 300*time.Millisecond); ok {
		t.Fatal("relay echoed a frame back to its sender")
	}
	if got := srv.Stats()["dropped"].(uint64); got == 0 {
		t.Fatal("dropped counter did not move")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	sess := SessionTag([]byte("secret"), "alice", "bob")
	same := SessionTag([]byte("secret"), "bob", "alice")
	if sess != same {
		t.Fatal("session tag depends on argument order")
	}
	other := SessionTag([]byte("secret"), "alice", "carol")
	if sess == other {
		t.Fatal("different peers share a session tag")
	}
	f := Frame(sess, KindData, []byte("abc"))
	gotSess, kind, payload, ok := Parse(f)
	if !ok || gotSess != sess || kind != KindData || string(payload) != "abc" {
		t.Fatalf("parse round trip failed: %v %d %q %v", gotSess, kind, payload, ok)
	}
	if _, _, _, ok := Parse([]byte("P2R1 short")); ok {
		t.Fatal("truncated frame accepted")
	}
}
