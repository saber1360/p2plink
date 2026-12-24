// Package stunx is a minimal STUN (RFC 5389/8489) implementation: just enough
// of the protocol to learn our own reflexive address, the NAT mapping
// behaviour and the NAT filtering behaviour. No dependencies.
package stunx

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	// MagicCookie is the STUN magic cookie.
	MagicCookie uint32 = 0x2112A442
	// HeaderSize is the fixed STUN header length.
	HeaderSize = 20

	TypeBindingRequest    uint16 = 0x0001
	TypeBindingResponse   uint16 = 0x0101
	TypeBindingError      uint16 = 0x0111
	attrMappedAddress     uint16 = 0x0001
	attrChangeRequest     uint16 = 0x0003
	attrXorMappedAddress  uint16 = 0x0020
	attrSoftware          uint16 = 0x8022
	attrResponseOrigin    uint16 = 0x802b
	attrOtherAddress      uint16 = 0x802c
	ChangeFlagChangeIP    uint32 = 0x04
	ChangeFlagChangePort  uint32 = 0x02
	attrChangedAddrFamily uint16 = 0x0005
)

// Attr is a raw TLV attribute.
type Attr struct {
	Type  uint16
	Value []byte
}

// Message is a parsed STUN message.
type Message struct {
	Type          uint16
	TransactionID [12]byte
	Attrs         []Attr
}

// Marshal serializes the message.
func (m *Message) Marshal() []byte {
	body := make([]byte, 0, 64)
	for _, a := range m.Attrs {
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], a.Type)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.Value)))
		body = append(body, hdr[:]...)
		body = append(body, a.Value...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
	}
	out := make([]byte, HeaderSize+len(body))
	binary.BigEndian.PutUint16(out[0:2], m.Type)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(body)))
	binary.BigEndian.PutUint32(out[4:8], MagicCookie)
	copy(out[8:20], m.TransactionID[:])
	copy(out[20:], body)
	return out
}

// Parse decodes a STUN message.
func Parse(b []byte) (*Message, error) {
	if len(b) < HeaderSize {
		return nil, errors.New("stunx: short message")
	}
	if binary.BigEndian.Uint32(b[4:8]) != MagicCookie {
		return nil, errors.New("stunx: bad magic cookie")
	}
	msg := &Message{Type: binary.BigEndian.Uint16(b[0:2])}
	copy(msg.TransactionID[:], b[8:20])
	length := int(binary.BigEndian.Uint16(b[2:4]))
	if HeaderSize+length > len(b) {
		return nil, errors.New("stunx: truncated attribute block")
	}
	off := HeaderSize
	for off+4 <= HeaderSize+length {
		at := binary.BigEndian.Uint16(b[off : off+2])
		al := int(binary.BigEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+al > len(b) {
			return nil, errors.New("stunx: truncated attribute")
		}
		v := make([]byte, al)
		copy(v, b[off:off+al])
		msg.Attrs = append(msg.Attrs, Attr{Type: at, Value: v})
		off += al
		if off%4 != 0 {
			off += 4 - off%4
		}
	}
	return msg, nil
}

// Get returns the first attribute of the given type.
func (m *Message) Get(t uint16) ([]byte, bool) {
	for _, a := range m.Attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

func xorAddrValue(ap netip.AddrPort, txid [12]byte) []byte {
	if ap.Addr().Is4() {
		v := make([]byte, 8)
		v[1] = 0x01
		binary.BigEndian.PutUint16(v[2:4], ap.Port()^uint16(MagicCookie>>16))
		a4 := ap.Addr().As4()
		var cookie [4]byte
		binary.BigEndian.PutUint32(cookie[:], MagicCookie)
		for i := 0; i < 4; i++ {
			v[4+i] = a4[i] ^ cookie[i]
		}
		return v
	}
	v := make([]byte, 20)
	v[1] = 0x02
	binary.BigEndian.PutUint16(v[2:4], ap.Port()^uint16(MagicCookie>>16))
	a16 := ap.Addr().As16()
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], MagicCookie)
	copy(mask[4:], txid[:])
	for i := 0; i < 16; i++ {
		v[4+i] = a16[i] ^ mask[i]
	}
	return v
}

func parseAddrAttr(v []byte, txid [12]byte, xor bool) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:4])
	if xor {
		port ^= uint16(MagicCookie >> 16)
	}
	switch v[1] {
	case 0x01:
		if len(v) < 8 {
			return netip.AddrPort{}, false
		}
		var a [4]byte
		copy(a[:], v[4:8])
		if xor {
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], MagicCookie)
			for i := 0; i < 4; i++ {
				a[i] ^= cookie[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom4(a), port), true
	case 0x02:
		if len(v) < 20 {
			return netip.AddrPort{}, false
		}
		var a [16]byte
		copy(a[:], v[4:20])
		if xor {
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], MagicCookie)
			copy(mask[4:], txid[:])
			for i := 0; i < 16; i++ {
				a[i] ^= mask[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(a), port), true
	}
	return netip.AddrPort{}, false
}

// Result is one binding response.
type Result struct {
	Mapped netip.AddrPort
	Origin netip.AddrPort
	Other  netip.AddrPort
	RTT    time.Duration
	From   netip.AddrPort
}

// Prober sends binding requests from a single, reusable UDP socket. Reusing
// one socket is mandatory: NAT mapping behaviour can only be observed by
// comparing what different servers see on the same local port.
type Prober struct {
	conn *net.UDPConn
}

// NewProber binds an ephemeral UDP socket.
func NewProber() (*Prober, error) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	return &Prober{conn: c}, nil
}

// NewProberConn wraps an existing socket.
func NewProberConn(c *net.UDPConn) *Prober { return &Prober{conn: c} }

// LocalAddr returns the local socket address.
func (p *Prober) LocalAddr() netip.AddrPort {
	ua, ok := p.conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap, _ := netip.AddrFromSlice(ua.IP)
	return netip.AddrPortFrom(ap.Unmap(), uint16(ua.Port))
}

// Close releases the socket.
func (p *Prober) Close() error { return p.conn.Close() }

// NewBindingRequest builds a binding request with a fresh transaction ID. It is
// exported so that a session socket can run STUN on itself: the reflexive
// address is only useful if it is learned on the exact socket that will carry
// media, otherwise the punched mapping points at a port nobody reads.
func NewBindingRequest(changeIP, changePort bool) (*Message, error) {
	msg := &Message{Type: TypeBindingRequest}
	if _, err := rand.Read(msg.TransactionID[:]); err != nil {
		return nil, err
	}
	if changeIP || changePort {
		var flags uint32
		if changeIP {
			flags |= ChangeFlagChangeIP
		}
		if changePort {
			flags |= ChangeFlagChangePort
		}
		v := make([]byte, 4)
		binary.BigEndian.PutUint32(v, flags)
		msg.Attrs = append(msg.Attrs, Attr{Type: attrChangeRequest, Value: v})
	}
	msg.Attrs = append(msg.Attrs, Attr{Type: attrSoftware, Value: []byte("p2plink")})
	return msg, nil
}

// DecodeBindingResponse turns a parsed binding response into a Result.
func DecodeBindingResponse(resp *Message, from netip.AddrPort, rtt time.Duration) Result {
	res := Result{RTT: rtt, From: from}
	if v, ok := resp.Get(attrXorMappedAddress); ok {
		res.Mapped, _ = parseAddrAttr(v, resp.TransactionID, true)
	} else if v, ok := resp.Get(attrMappedAddress); ok {
		res.Mapped, _ = parseAddrAttr(v, resp.TransactionID, false)
	}
	// A dual-stack socket reports an IPv4 mapping as ::ffff:a.b.c.d. Left
	// unmapped, that address fails every IsPrivate/IsLoopback check and the
	// candidate gets classified as a WAN path, which would defeat LAN-first.
	res.Mapped = unmap(res.Mapped)
	if v, ok := resp.Get(attrResponseOrigin); ok {
		res.Origin, _ = parseAddrAttr(v, resp.TransactionID, false)
		res.Origin = unmap(res.Origin)
	}
	if v, ok := resp.Get(attrOtherAddress); ok {
		res.Other, _ = parseAddrAttr(v, resp.TransactionID, false)
		res.Other = unmap(res.Other)
	}
	return res
}

// unmap normalises a 4-in-6 address to its IPv4 form, leaving others untouched.
func unmap(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() || !ap.Addr().Is4In6() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// Binding performs one binding transaction.
func (p *Prober) Binding(ctx context.Context, server netip.AddrPort, changeIP, changePort bool) (Result, error) {
	msg, err := NewBindingRequest(changeIP, changePort)
	if err != nil {
		return Result{}, err
	}

	start := time.Now()
	if _, err := p.conn.WriteToUDPAddrPort(msg.Marshal(), server); err != nil {
		return Result{}, err
	}

	deadline := start.Add(600 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	buf := make([]byte, 1500)
	for {
		if err := p.conn.SetReadDeadline(deadline); err != nil {
			return Result{}, err
		}
		n, from, err := p.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return Result{}, fmt.Errorf("stunx: no response from %s: %w", server, err)
		}
		resp, err := Parse(buf[:n])
		if err != nil {
			continue
		}
		if resp.Type != TypeBindingResponse || resp.TransactionID != msg.TransactionID {
			continue
		}
		return DecodeBindingResponse(resp, from, time.Since(start)), nil
	}
}

// Server is a tiny STUN responder used for tests, self-tests and for the
// deployed reference server. It supports CHANGE-REQUEST so that NAT filtering
// behaviour can be measured.
type Server struct {
	conns   []*net.UDPConn
	addrs   []netip.AddrPort
	primary int
	closed  chan struct{}
}

// ListenServer binds every address. The first address is the primary one.
func ListenServer(addrs ...string) (*Server, error) {
	s := &Server{closed: make(chan struct{})}
	for _, a := range addrs {
		ua, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			s.Close()
			return nil, err
		}
		c, err := net.ListenUDP("udp", ua)
		if err != nil {
			s.Close()
			return nil, err
		}
		ap, _ := netip.ParseAddrPort(c.LocalAddr().String())
		s.conns = append(s.conns, c)
		s.addrs = append(s.addrs, ap)
	}
	if len(s.conns) == 0 {
		return nil, errors.New("stunx: no listener")
	}
	return s, nil
}

// Addrs returns the bound addresses.
func (s *Server) Addrs() []netip.AddrPort { return s.addrs }

// Serve runs until Close.
func (s *Server) Serve() {
	for i, c := range s.conns {
		go s.serveConn(c, i)
	}
}

func (s *Server) serveConn(c *net.UDPConn, idx int) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		req, err := Parse(buf[:n])
		if err != nil || req.Type != TypeBindingRequest {
			continue
		}
		var change uint32
		if v, ok := req.Get(attrChangeRequest); ok && len(v) >= 4 {
			change = binary.BigEndian.Uint32(v)
		}
		egress := idx
		if change&(ChangeFlagChangeIP|ChangeFlagChangePort) != 0 && len(s.conns) > 1 {
			egress = s.pickEgress(idx, change)
		}
		resp := &Message{Type: TypeBindingResponse, TransactionID: req.TransactionID}
		resp.Attrs = append(resp.Attrs,
			Attr{Type: attrXorMappedAddress, Value: xorAddrValue(from, req.TransactionID)},
			Attr{Type: attrResponseOrigin, Value: plainAddrValue(s.addrs[egress])},
		)
		if len(s.addrs) > 1 {
			other := s.addrs[0]
			if egress == 0 {
				other = s.addrs[1]
			}
			resp.Attrs = append(resp.Attrs, Attr{Type: attrOtherAddress, Value: plainAddrValue(other)})
		}
		_, _ = s.conns[egress].WriteToUDPAddrPort(resp.Marshal(), from)
	}
}

func (s *Server) pickEgress(idx int, change uint32) int {
	cur := s.addrs[idx]
	wantIP, wantPort := cur.Addr(), cur.Port()
	if change&ChangeFlagChangeIP != 0 {
		for _, a := range s.addrs {
			if a.Addr() != wantIP {
				wantIP = a.Addr()
				break
			}
		}
	}
	if change&ChangeFlagChangePort != 0 {
		for _, a := range s.addrs {
			if a.Addr() == wantIP && a.Port() != wantPort {
				wantPort = a.Port()
				break
			}
		}
	}
	for i, a := range s.addrs {
		if a.Addr() == wantIP && a.Port() == wantPort {
			return i
		}
	}
	return idx
}

func plainAddrValue(ap netip.AddrPort) []byte {
	if ap.Addr().Is4() {
		v := make([]byte, 8)
		v[1] = 0x01
		binary.BigEndian.PutUint16(v[2:4], ap.Port())
		a4 := ap.Addr().As4()
		copy(v[4:8], a4[:])
		return v
	}
	v := make([]byte, 20)
	v[1] = 0x02
	binary.BigEndian.PutUint16(v[2:4], ap.Port())
	a16 := ap.Addr().As16()
	copy(v[4:20], a16[:])
	return v
}

// Close stops the server.
func (s *Server) Close() {
	for _, c := range s.conns {
		_ = c.Close()
	}
}
