// Package labnet is a deterministic, in-process UDP network with configurable
// NAT behaviour. It exists so that hole punching, NAT aging and path selection
// can be tested without touching the real network and without root.
//
// Address model: every node has a private address (192.168.<n>.2:port) and a
// public address (198.51.100.<n>:port). Packets are routed by public address
// and the true source public address is preserved on delivery, which is
// exactly the property real hole punching depends on.
package labnet

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// Mapping is NAT mapping behaviour.
type Mapping int

const (
	MappingEIM Mapping = iota
	MappingADM
	MappingAPDM
)

func (m Mapping) String() string {
	switch m {
	case MappingEIM:
		return "EIM"
	case MappingADM:
		return "ADM"
	case MappingAPDM:
		return "APDM"
	}
	return "?"
}

// Filtering is NAT filtering behaviour.
type Filtering int

const (
	FilterEIF Filtering = iota
	FilterADF
	FilterAPDF
)

func (f Filtering) String() string {
	switch f {
	case FilterEIF:
		return "EIF"
	case FilterADF:
		return "ADF"
	case FilterAPDF:
		return "APDF"
	}
	return "?"
}

// Profile is one node's NAT behaviour.
type Profile struct {
	Mapping   Mapping
	Filtering Filtering
	// Timeout is the idle timeout of a mapping. Zero means "never expires".
	Timeout  time.Duration
	PortBase uint16
	PortStep uint16
	// Hairpin controls whether traffic from an internal peer to the same
	// external IP is looped back (many consumer NATs do not support it).
	Hairpin bool
}

// Network is the shared simulated internet.
type Network struct {
	mu       sync.Mutex
	nodes    []*Node
	now      func() time.Time
	buf      []byte
	blackout bool
}

// SetBlackout cuts every link in the simulated internet. It is the deterministic
// way to test dead-path detection and recovery: no loss model, no flakiness,
// exactly the "cable pulled" case.
func (n *Network) SetBlackout(on bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.blackout = on
}

// Blackout reports whether the simulated internet is down.
func (n *Network) Blackout() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.blackout
}

// New creates an empty network.
func New() *Network {
	return &Network{now: time.Now}
}

// SetClock replaces the clock, used to test mapping aging without sleeping.
func (n *Network) SetClock(fn func() time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.now = fn
}

// Now reports network time.
func (n *Network) Now() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.now()
}

// AddNode attaches a node with the given NAT profile.
func (n *Network) AddNode(id string, p Profile) *Node {
	n.mu.Lock()
	defer n.mu.Unlock()
	idx := len(n.nodes) + 1
	if p.PortStep == 0 {
		p.PortStep = 1
	}
	if p.PortBase == 0 {
		p.PortBase = 40000
	}
	node := &Node{
		ID:         id,
		net:        n,
		prof:       p,
		idx:        idx,
		internalIP: netip.AddrFrom4([4]byte{192, 168, byte(idx), 2}),
		publicIP:   netip.AddrFrom4([4]byte{198, 51, 100, byte(idx)}),
		socks:      make(map[uint16]*Socket),
		maps:       make(map[string]*mapping),
		byPort:     make(map[uint16]*mapping),
		nextPort:   p.PortBase,
	}
	n.nodes = append(n.nodes, node)
	return node
}

// Mapping is one NAT binding.
type mapping struct {
	key      string
	sock     *Socket
	destIP   netip.Addr
	destPort uint16
	public   netip.AddrPort
	lastUsed time.Time
}

// socket is one local UDP port of a node.
type Socket struct {
	node *Node
	port uint16

	// Recv is called for every delivered datagram. Set before sending.
	Recv func(from netip.AddrPort, data []byte)
}

// LocalAddr is the private address of the socket.
func (s *Socket) LocalAddr() netip.AddrPort {
	return netip.AddrPortFrom(s.node.internalIP, s.port)
}

// Send transmits a datagram to a public address.
func (s *Socket) Send(to netip.AddrPort, data []byte) error {
	_, err := s.send(to, data)
	return err
}

// Node is a simulated host behind one NAT.
type Node struct {
	ID   string
	net  *Network
	prof Profile
	idx  int

	internalIP netip.Addr
	publicIP   netip.Addr

	mu       sync.Mutex
	socks    map[uint16]*Socket
	maps     map[string]*mapping
	byPort   map[uint16]*mapping
	nextPort uint16
	// nextLocal hands out private ephemeral ports for Dial.
	nextLocal uint16
	dropped   int
}

// Profile returns the NAT profile.
func (n *Node) Profile() Profile { return n.prof }

// PublicIP returns the node's public address prefix.
func (n *Node) PublicIP() netip.Addr { return n.publicIP }

// Dial opens a new local port on this node.
func (n *Node) Dial() *Socket {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.nextLocal++
	port := uint16(20000 + n.nextLocal)
	s := &Socket{node: n, port: port}
	n.socks[port] = s
	return s
}

// Dropped returns how many inbound packets the NAT dropped (aged mapping or
// filtering miss). Useful assertions in tests.
func (n *Node) Dropped() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.dropped
}

// Reflexive returns the public mapping this socket uses towards dest. It is
// the labnet equivalent of a STUN query, and it deliberately runs on the same
// socket that will later carry media: that is what makes the punched hole
// land on a socket somebody is actually reading.
func (s *Socket) Reflexive(dest netip.AddrPort) netip.AddrPort {
	pub, err := s.send(dest, []byte{0})
	if err != nil {
		return netip.AddrPort{}
	}
	return pub
}

func (s *Socket) send(to netip.AddrPort, data []byte) (netip.AddrPort, error) {
	n := s.node
	n.mu.Lock()
	now := n.net.Now()

	m := n.mappingFor(s, to, now)
	if m == nil {
		n.mu.Unlock()
		return netip.AddrPort{}, errors.New("labnet: no mapping available")
	}
	m.lastUsed = now
	src := m.public
	n.mu.Unlock()

	// Route to the destination node by public IP.
	dst := n.net.nodeByPublicIP(to.Addr())
	if dst == nil {
		return src, fmt.Errorf("labnet: no route to %s", to.Addr())
	}
	dst.deliver(src, to, data)
	return src, nil
}

func (n *Node) mappingFor(s *Socket, to netip.AddrPort, now time.Time) *mapping {
	var key string
	switch n.prof.Mapping {
	case MappingEIM:
		key = fmt.Sprintf("%d", s.port)
	case MappingADM:
		key = fmt.Sprintf("%d|%s", s.port, to.Addr())
	default:
		key = fmt.Sprintf("%d|%s", s.port, to)
	}
	if m, ok := n.maps[key]; ok {
		if n.prof.Timeout > 0 && now.Sub(m.lastUsed) > n.prof.Timeout {
			// Aged out: a real NAT would have freed the port, so the peer's
			// punched hole is now dead. Allocate a fresh mapping.
			delete(n.maps, key)
			delete(n.byPort, m.public.Port())
		} else {
			m.lastUsed = now
			return m
		}
	}
	n.nextPort += n.prof.PortStep
	if n.nextPort < n.prof.PortBase {
		n.nextPort = n.prof.PortBase
	}
	port := n.nextPort
	for n.byPort[port] != nil {
		port += n.prof.PortStep
	}
	m := &mapping{
		key:      key,
		sock:     s,
		destIP:   to.Addr(),
		destPort: to.Port(),
		public:   netip.AddrPortFrom(n.publicIP, port),
		lastUsed: now,
	}
	n.maps[key] = m
	n.byPort[port] = m
	return m
}

func (n *Node) deliver(from, to netip.AddrPort, data []byte) {
	if n.net.Blackout() {
		n.mu.Lock()
		n.dropped++
		n.mu.Unlock()
		return
	}
	n.mu.Lock()
	m := n.byPort[to.Port()]
	if m == nil {
		n.dropped++
		n.mu.Unlock()
		return
	}
	now := n.net.Now()
	if n.prof.Timeout > 0 && now.Sub(m.lastUsed) > n.prof.Timeout {
		delete(n.maps, m.key)
		delete(n.byPort, m.public.Port())
		n.dropped++
		n.mu.Unlock()
		return
	}
	allowed := false
	switch n.prof.Filtering {
	case FilterEIF:
		allowed = true
	case FilterADF:
		for _, om := range n.maps {
			if om.destIP == from.Addr() {
				allowed = true
				break
			}
		}
	case FilterAPDF:
		for _, om := range n.maps {
			if om.destIP == from.Addr() && om.destPort == from.Port() {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		n.dropped++
		n.mu.Unlock()
		return
	}
	m.lastUsed = now
	s := m.sock
	n.mu.Unlock()

	if s.Recv != nil {
		buf := make([]byte, len(data))
		copy(buf, data)
		s.Recv(from, buf)
	}
}

func (n *Network) nodeByPublicIP(ip netip.Addr) *Node {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, node := range n.nodes {
		if node.publicIP == ip {
			return node
		}
	}
	return nil
}
