// Package udpio owns the one UDP socket a session is allowed to use.
//
// The single-socket rule is not a style choice. A NAT mapping is keyed by the
// local (address, port) pair, so STUN discovery, hole punching, keepalive and
// media must all leave through the same file descriptor. Opening a second
// socket silently produces a second mapping, the peer punches a hole nobody is
// reading, and the call dies with "NAT type mismatch" symptoms that are really
// a bug in this layer.
//
// Because the same socket carries STUN responses and session traffic, the read
// loop demultiplexes on the STUN magic cookie: STUN replies go to a small
// waiter channel, everything else goes to the session.
package udpio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/saber1360/p2plink/internal/natprobe"
	"github.com/saber1360/p2plink/internal/stunx"
)

const (
	// readBuffer is deliberately large: a burst of punching probes plus a
	// 120ms video frame must not be dropped by a shallow kernel buffer.
	readBuffer  = 4 << 20
	writeBuffer = 1 << 20
	// inboundQueue is the hand-off depth to the session kernel.
	inboundQueue = 512
	// stunQueue holds at most a handful of binding responses.
	stunQueue = 16
	// maxDatagram caps the read buffer for one packet.
	maxDatagram = 64 << 10
)

// Inbound is one received datagram.
type Inbound struct {
	From    netip.AddrPort
	Payload []byte
	At      time.Time
}

// Socket is a UDP socket shared by discovery, punching, keepalive and data.
type Socket struct {
	conn *net.UDPConn
	in   chan Inbound
	stun chan []byte
	done chan struct{}

	closeOnce sync.Once
	wg        sync.WaitGroup

	mu       sync.Mutex
	last     map[netip.AddrPort]time.Time
	startOne sync.Once

	packetsIn  atomic.Uint64
	packetsOut atomic.Uint64
	bytesIn    atomic.Uint64
	bytesOut   atomic.Uint64
	dropped    atomic.Uint64
}

// Listen binds a dual-stack UDP socket. Port 0 asks for an ephemeral port.
func Listen(port int) (*Socket, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, fmt.Errorf("udpio: listen: %w", err)
	}
	return NewSocket(conn), nil
}

// NewSocket wraps an existing connection and starts the read loop. The loop
// starts immediately because STUN replies are demultiplexed here too: a
// Binding call before "start" would otherwise wait for a reader that never runs.
func NewSocket(conn *net.UDPConn) *Socket {
	_ = conn.SetReadBuffer(readBuffer)
	_ = conn.SetWriteBuffer(writeBuffer)
	s := &Socket{
		conn: conn,
		in:   make(chan Inbound, inboundQueue),
		stun: make(chan []byte, stunQueue),
		done: make(chan struct{}),
		last: make(map[netip.AddrPort]time.Time),
	}
	s.Start()
	return s
}

// Conn exposes the underlying socket, for callers that need socket options.
// The read loop must not be started while another component reads directly.
func (s *Socket) Conn() *net.UDPConn { return s.conn }

// Local returns the bound address.
func (s *Socket) Local() netip.AddrPort {
	ua, ok := s.conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ip, _ := netip.AddrFromSlice(ua.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(ua.Port))
}

// Inbound is the session's packet stream.
func (s *Socket) Inbound() <-chan Inbound { return s.in }

// Send writes one datagram. It is safe for concurrent use.
func (s *Socket) Send(to netip.AddrPort, payload []byte) error {
	if !to.IsValid() {
		return errors.New("udpio: invalid destination")
	}
	n, err := s.conn.WriteToUDPAddrPort(payload, to)
	if err != nil {
		return err
	}
	s.packetsOut.Add(1)
	s.bytesOut.Add(uint64(n))
	return nil
}

// Start launches the read loop. It is idempotent: NewSocket already started it,
// so this exists for callers that prefer to make the hand-off explicit.
func (s *Socket) Start() {
	s.startOne.Do(func() {
		s.wg.Add(1)
		go s.readLoop()
	})
}

// Close stops the read loop and releases the socket.
func (s *Socket) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		err = s.conn.Close()
	})
	s.wg.Wait()
	return err
}

func (s *Socket) readLoop() {
	defer s.wg.Done()
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		now := time.Now()
		s.mu.Lock()
		s.last[from] = now
		s.mu.Unlock()
		s.packetsIn.Add(1)
		s.bytesIn.Add(uint64(n))

		if isSTUN(payload) {
			select {
			case s.stun <- payload:
			default:
				s.dropped.Add(1)
			}
			continue
		}
		select {
		case s.in <- Inbound{From: from, Payload: payload, At: now}:
		default:
			// Never block the socket: a full queue means the session is
			// wedged, and dropping is strictly better than stalling reads.
			s.dropped.Add(1)
		}
	}
}

func isSTUN(b []byte) bool {
	return len(b) >= 20 && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == stunx.MagicCookie
}

// LastRecv reports when a packet was last received from addr.
func (s *Socket) LastRecv(from netip.AddrPort) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last[from]
}

// Counters reports packet and byte totals plus the drop count.
func (s *Socket) Counters() (pktsIn, pktsOut, bytesIn, bytesOut, dropped uint64) {
	return s.packetsIn.Load(), s.packetsOut.Load(), s.bytesIn.Load(), s.bytesOut.Load(), s.dropped.Load()
}

// Binding performs one STUN transaction on this socket. It works both before
// and after Start(): replies are routed to a side channel, never to the session.
func (s *Socket) Binding(ctx context.Context, server netip.AddrPort, changeIP, changePort bool) (stunx.Result, error) {
	req, err := stunx.NewBindingRequest(changeIP, changePort)
	if err != nil {
		return stunx.Result{}, err
	}
	if _, err := s.conn.WriteToUDPAddrPort(req.Marshal(), server); err != nil {
		return stunx.Result{}, err
	}
	start := time.Now()
	deadline := start.Add(800 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return stunx.Result{}, ctx.Err()
		case <-timer.C:
			return stunx.Result{}, fmt.Errorf("udpio: no STUN response from %s", server)
		case raw := <-s.stun:
			resp, err := stunx.Parse(raw)
			if err != nil || resp.Type != stunx.TypeBindingResponse {
				continue
			}
			if resp.TransactionID != req.TransactionID {
				continue
			}
			return stunx.DecodeBindingResponse(resp, server, time.Since(start)), nil
		}
	}
}

// Refresh learns this socket's reflex address and NAT mapping behaviour. It is
// also the re-gather primitive used by the level-2 recovery path, which is why
// it runs on the live socket rather than on a throwaway one.
func (s *Socket) Refresh(ctx context.Context, servers []netip.AddrPort) (natprobe.Profile, error) {
	obs := make([]natprobe.Observation, 0, len(servers))
	for _, srv := range servers {
		res, err := s.Binding(ctx, srv, false, false)
		if err != nil {
			continue
		}
		obs = append(obs, natprobe.Observation{Server: srv, Mapped: res.Mapped, RTT: res.RTT, Other: res.Other})
	}
	return natprobe.Classify(obs)
}
