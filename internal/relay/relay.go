// Package relay is the stateless datagram relay.
//
// "Stateless" is meant in the sense that matters for cost: the relay keeps an
// endpoint registry (who is in which session) and nothing else. It never
// buffers, reorders, inspects or decrypts payloads, so a relay node can be
// replaced or restarted between two packets without breaking a session, and one
// process scales to as many sessions as its socket table allows.
//
// The registry entry is also what makes the relay usable as a hot standby: both
// peers refresh it every 25s, so the path is warm before it is needed and can
// take over media in one RTT when a direct path dies.
package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Frame kinds.
const (
	KindRegister byte = 0
	KindData     byte = 1
	KindProbe    byte = 2
	KindAck      byte = 3
)

// Magic prefixes every relay frame.
var Magic = [4]byte{'P', '2', 'R', '1'}

const (
	headerSize = 4 + 8 + 1
	// entryTTL keeps a dead session from pinning a table slot forever. It is
	// four times the 25s client refresh, so a single lost keepalive is safe.
	entryTTL = 100 * time.Second
	// maxSessions bounds memory; the relay refuses new sessions beyond it
	// instead of degrading everyone else's forwarding.
	maxSessions = 1 << 18
)

// SessionTag derives the 8 byte session identifier both peers must use. It is
// stable for a given secret and pair, and unrelated across pairs.
func SessionTag(secret []byte, a, b string) [8]byte {
	if a > b {
		a, b = b, a
	}
	h := sha256.New()
	h.Write(secret)
	h.Write([]byte{0})
	h.Write([]byte(a))
	h.Write([]byte{0})
	h.Write([]byte(b))
	sum := h.Sum(nil)
	var tag [8]byte
	copy(tag[:], sum[:8])
	return tag
}

// Frame builds one relay datagram.
func Frame(sess [8]byte, kind byte, payload []byte) []byte {
	out := make([]byte, headerSize+len(payload))
	copy(out[0:4], Magic[:])
	copy(out[4:12], sess[:])
	out[12] = kind
	copy(out[headerSize:], payload)
	return out
}

// Parse splits a relay datagram. ok is false for anything that is not ours.
func Parse(b []byte) (sess [8]byte, kind byte, payload []byte, ok bool) {
	if len(b) < headerSize || !bytes.Equal(b[0:4], Magic[:]) {
		return sess, 0, nil, false
	}
	copy(sess[:], b[4:12])
	kind = b[12]
	return sess, kind, b[headerSize:], true
}

// Pending reports whether b looks like the start of a relay frame. Used by the
// session kernel to route inbound packets without a full parse.
func Pending(b []byte) bool {
	return len(b) >= 4 && bytes.Equal(b[0:4], Magic[:])
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

// Server forwards datagrams between the two endpoints of a session.
type Server struct {
	conn *net.UDPConn

	mu       sync.Mutex
	sessions map[[8]byte]*pair

	framesIn  uint64
	framesOut uint64
	dropped   uint64
	refused   uint64
}

type pair struct {
	a, b     netip.AddrPort
	aAt, bAt time.Time
}

// NewServer binds the relay port.
func NewServer(port int) (*Server, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, fmt.Errorf("relay: listen: %w", err)
	}
	return NewServerConn(conn), nil
}

// NewServerConn wraps an existing socket, for tests.
func NewServerConn(conn *net.UDPConn) *Server {
	return &Server{conn: conn, sessions: make(map[[8]byte]*pair)}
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

// Close releases the socket.
func (s *Server) Close() error { return s.conn.Close() }

// Serve runs the forwarding loop plus a reaper.
func (s *Server) Serve() error {
	go s.reap()
	buf := make([]byte, 64<<10)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		s.handle(payload, from)
	}
}

func (s *Server) handle(b []byte, from netip.AddrPort) {
	sess, kind, payload, ok := Parse(b)
	if !ok {
		return
	}
	s.mu.Lock()
	s.framesIn++
	p, exists := s.sessions[sess]
	if kind == KindRegister || !exists {
		if !exists {
			if len(s.sessions) >= maxSessions {
				s.refused++
				s.mu.Unlock()
				return
			}
			p = &pair{}
			s.sessions[sess] = p
		}
		now := time.Now()
		switch {
		case !p.a.IsValid() || p.a == from:
			p.a, p.aAt = from, now
		case !p.b.IsValid() || p.b == from:
			p.b, p.bAt = from, now
		default:
			// A third endpoint claiming a full session replaces the stale side.
			if p.aAt.Before(p.bAt) {
				p.a, p.aAt = from, now
			} else {
				p.b, p.bAt = from, now
			}
		}
	}
	// Any traffic from a known endpoint refreshes it, so pure data sessions do
	// not depend on the explicit keepalive to stay registered.
	now := time.Now()
	if p.a == from {
		p.aAt = now
	} else if p.b == from {
		p.bAt = now
	}
	dst, okDst := p.other(from)
	s.mu.Unlock()

	if !okDst {
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
		return
	}
	if _, err := s.conn.WriteToUDPAddrPort(Frame(sess, kind, payload), dst); err != nil {
		s.mu.Lock()
		s.dropped++
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.framesOut++
	s.mu.Unlock()
}

func (p *pair) other(from netip.AddrPort) (netip.AddrPort, bool) {
	switch {
	case p.a == from && p.b.IsValid():
		return p.b, true
	case p.b == from && p.a.IsValid():
		return p.a, true
	}
	return netip.AddrPort{}, false
}

func (s *Server) reap() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for range t.C {
		now := time.Now()
		s.mu.Lock()
		for k, p := range s.sessions {
			if now.Sub(p.aAt) > entryTTL && now.Sub(p.bAt) > entryTTL {
				delete(s.sessions, k)
			}
		}
		s.mu.Unlock()
	}
}

// Stats reports counters for the HTTP status endpoint.
func (s *Server) Stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{
		"sessions":  len(s.sessions),
		"frames_in": s.framesIn, "frames_out": s.framesOut,
		"dropped": s.dropped, "refused": s.refused,
	}
}

// DecodeSession is a helper for logging.
func DecodeSession(sess [8]byte) string {
	return fmt.Sprintf("%x", binary.BigEndian.Uint64(sess[:]))
}
