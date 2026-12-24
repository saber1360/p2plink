// Package lanx is the LAN-first half of candidate gathering.
//
// Two peers on the same link should never touch a STUN server, a relay or a
// hole punch: they should exchange host addresses and be done in one RTT. That
// is both the lowest latency path available and the only one that cannot be
// broken by a NAT rebind, so the kernel always seeds LAN candidates first.
//
// Two mechanisms feed it:
//
//   - host candidates carried over signalling (always available, and the reason
//     LAN-first works without any extra protocol);
//   - a best-effort multicast beacon for the case where the peers have no
//     rendezvous server at all (air-gapped LAN, conference Wi-Fi).
package lanx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/saber1360/p2plink/internal/core"
)

// Magic prefixes the beacon.
var Magic = [5]byte{'P', '2', 'L', 'N', '1'}

const (
	// Port is the well-known discovery port.
	Port = 47811
	// Group is the multicast group used for announcements. It sits in the
	// administratively scoped range, so it never leaves the local link.
	Group = "239.255.77.77"
)

// Hello is the beacon payload.
type Hello struct {
	ID   string `json:"id"`
	Port uint16 `json:"port"`
}

// EncodeHello serialises a beacon.
func EncodeHello(h Hello) []byte {
	b, _ := json.Marshal(h)
	out := make([]byte, 0, len(Magic)+len(b))
	out = append(out, Magic[:]...)
	return append(out, b...)
}

// DecodeHello parses a beacon.
func DecodeHello(b []byte) (Hello, bool) {
	if len(b) < len(Magic) {
		return Hello{}, false
	}
	for i, c := range Magic {
		if b[i] != c {
			return Hello{}, false
		}
	}
	var h Hello
	if err := json.Unmarshal(b[len(Magic):], &h); err != nil || h.ID == "" || h.Port == 0 {
		return Hello{}, false
	}
	return h, true
}

// LocalCandidates enumerates this host's direct addresses on the given session
// port. Loopback is included on purpose: two processes on one machine are a
// legitimate "LAN" and loopback is the lowest latency path that exists.
func LocalCandidates(port uint16) []core.Candidate {
	out := []core.Candidate{
		{Type: core.TypeHost, Addr: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port), Source: "loopback"},
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			out = append(out, core.Candidate{
				Type:   core.TypeHost,
				Addr:   netip.AddrPortFrom(ip, port),
				Source: ifi.Name,
			})
		}
	}
	return dedup(out)
}

func dedup(in []core.Candidate) []core.Candidate {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, c := range in {
		if _, ok := seen[c.ID()]; ok {
			continue
		}
		seen[c.ID()] = struct{}{}
		out = append(out, c)
	}
	return out
}

// Discovery is a best-effort multicast beacon. Every failure mode here is
// non-fatal: signalling-carried host candidates already cover the LAN case, so a
// missing multicast route must not stop a session.
type Discovery struct {
	conn *net.UDPConn
	self Hello
	peer string

	mu    sync.Mutex
	peers map[string]netip.AddrPort

	closed chan struct{}
	once   sync.Once
}

// Listen joins the discovery group. It fails on hosts where the group cannot be
// joined (some managed Wi-Fi networks); callers should treat that as "no
// beacon" rather than as an error worth reporting.
func Listen(self Hello, peer string) (*Discovery, error) {
	group, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", Group, Port))
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenMulticastUDP("udp4", nil, group)
	if err != nil {
		return nil, fmt.Errorf("lanx: join %s: %w", Group, err)
	}
	_ = conn.SetReadBuffer(64 << 10)
	return &Discovery{conn: conn, self: self, peer: peer, peers: make(map[string]netip.AddrPort), closed: make(chan struct{})}, nil
}

// Addr is the local discovery socket address.
func (d *Discovery) Addr() netip.AddrPort {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), Port)
}

// Run announces and listens until Close.
func (d *Discovery) Run() {
	d.announce()
	go func() {
		t := time.NewTicker(700 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-d.closed:
				return
			case <-t.C:
				d.announce()
			}
		}
	}()

	buf := make([]byte, 2048)
	for {
		n, from, err := d.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		h, ok := DecodeHello(buf[:n])
		if !ok || h.ID == d.self.ID || (d.peer != "" && h.ID != d.peer) {
			continue
		}
		ap := netip.AddrPortFrom(from.Addr().Unmap(), h.Port)
		d.mu.Lock()
		d.peers[h.ID] = ap
		d.mu.Unlock()
		// Answer unicast immediately: the announcer may have a shorter listen
		// window than its announce period.
		_, _ = d.conn.WriteToUDPAddrPort(EncodeHello(d.self), from)
	}
}

// announce sends the beacon to the group and to the limited broadcast address,
// which covers networks that filter multicast.
func (d *Discovery) announce() {
	b := EncodeHello(d.self)
	if group, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", Group, Port)); err == nil {
		_, _ = d.conn.WriteToUDP(b, group)
	}
	if bcast, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("255.255.255.255:%d", Port)); err == nil {
		_, _ = d.conn.WriteToUDP(b, bcast)
	}
}

// Peers returns the discovered peers as LAN candidates.
func (d *Discovery) Peers() []core.Candidate {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]core.Candidate, 0, len(d.peers))
	for _, ap := range d.peers {
		out = append(out, core.Candidate{Type: core.TypeMDNS, Addr: ap, Source: "multicast"})
	}
	return out
}

// Close stops the beacon.
func (d *Discovery) Close() error {
	var err error
	d.once.Do(func() {
		close(d.closed)
		err = d.conn.Close()
	})
	return err
}

// ErrDisabled marks a deliberately absent beacon.
var ErrDisabled = errors.New("lanx: discovery disabled")
