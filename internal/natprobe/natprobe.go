// Package natprobe turns raw STUN observations into a NAT profile: mapping
// behaviour (which decides whether hole punching can work at all), filtering
// behaviour (which decides whether a punched hole stays open), and RTT
// statistics (which feed the arbiter baseline).
package natprobe

import (
	"context"
	"net/netip"
	"sort"
	"time"

	"github.com/saber1360/p2plink/internal/stunx"
)

// Mapping is the NAT mapping behaviour, RFC 4787 terminology.
type Mapping int

const (
	MappingUnknown Mapping = iota
	// MappingEIM: endpoint independent. One public port for everything. The
	// only behaviour that makes hole punching reliable.
	MappingEIM
	// MappingADM: address dependent. Public port depends on destination IP.
	MappingADM
	// MappingAPDM: address and port dependent ("symmetric"). Port differs
	// per destination, so the port learned via STUN is useless to the peer.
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
	return "unknown"
}

// Symmetric reports whether punching is expected to be unreliable.
func (m Mapping) Symmetric() bool { return m == MappingADM || m == MappingAPDM }

// Filtering is the NAT filtering behaviour, RFC 4787 terminology.
type Filtering int

const (
	FilterUnknown Filtering = iota
	FilterEIF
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
	return "unknown"
}

// Observation is what one STUN server saw for one of our sockets.
type Observation struct {
	Server netip.AddrPort
	Mapped netip.AddrPort
	RTT    time.Duration
	// Other is the OTHER-ADDRESS the server advertised, if any.
	Other netip.AddrPort
}

// Profile is the full NAT characterisation.
type Profile struct {
	Mapping   Mapping        `json:"mapping"`
	Filtering Filtering      `json:"filtering"`
	Public    netip.AddrPort `json:"public"`
	RTTMin    time.Duration  `json:"rtt_min"`
	RTTAvg    time.Duration  `json:"rtt_avg"`
	// PortStep is the observed stride between consecutive public ports, which
	// is what birthday punching predicts with.
	PortStep int              `json:"port_step"`
	Servers  []netip.AddrPort `json:"servers"`
}

// Punchable reports whether direct punching has a realistic chance.
func (p Profile) Punchable() bool { return p.Mapping == MappingEIM }

// Classify turns raw observations into a profile without touching the network.
// It is what a session socket uses after refreshing its own reflex address:
// the session already owns the socket, so it can only afford the mapping and
// RTT part of the characterisation, not the filtering probes.
func Classify(obs []Observation) (Profile, error) {
	if len(obs) == 0 {
		return Profile{}, errNoServer
	}
	rtts := make([]time.Duration, 0, len(obs))
	servers := make([]netip.AddrPort, 0, len(obs))
	for _, o := range obs {
		rtts = append(rtts, o.RTT)
		servers = append(servers, o.Server)
	}
	prof := Profile{
		Mapping: classifyMapping(obs),
		Public:  obs[0].Mapped,
		Servers: servers,
	}
	prof.RTTMin, prof.RTTAvg = summarizeRTT(rtts)
	prof.PortStep = estimateStep(obs)
	return prof, nil
}

// Probe characterises the NAT using at least two STUN servers on distinct
// endpoints. The first server should advertise OTHER-ADDRESS for the filtering
// tests to be conclusive.
func Probe(ctx context.Context, servers []netip.AddrPort) (Profile, error) {
	prober, err := stunx.NewProber()
	if err != nil {
		return Profile{}, err
	}
	defer prober.Close()

	obs := make([]Observation, 0, len(servers))
	for _, s := range servers {
		var res stunx.Result
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			res, err = prober.Binding(ctx, s, false, false)
			if err == nil {
				break
			}
		}
		if err != nil {
			continue
		}
		obs = append(obs, Observation{Server: s, Mapped: res.Mapped, RTT: res.RTT, Other: res.Other})
	}
	prof, err := Classify(obs)
	if err != nil {
		return Profile{}, err
	}
	prof.Filtering = probeFiltering(ctx, prober, obs[0])
	return prof, nil
}

var errNoServer = &probeError{"natprobe: no STUN server answered"}

type probeError struct{ s string }

func (e *probeError) Error() string { return e.s }

// classifyMapping implements the standard comparison: same public port for
// every destination means endpoint independent mapping.
func classifyMapping(obs []Observation) Mapping {
	if len(obs) == 0 {
		return MappingUnknown
	}
	byIP := make(map[netip.Addr]uint16)
	samePort := true
	first := obs[0].Mapped.Port()
	for _, o := range obs {
		if o.Mapped.Port() != first || o.Mapped.Addr() != obs[0].Mapped.Addr() {
			samePort = false
		}
		if prev, ok := byIP[o.Server.Addr()]; ok && prev != o.Mapped.Port() {
			// Same destination IP but a different public port: the port
			// depends on the destination port too.
			return MappingAPDM
		}
		byIP[o.Server.Addr()] = o.Mapped.Port()
	}
	if samePort {
		return MappingEIM
	}
	if len(byIP) > 1 {
		// Different destination IPs produced different ports, but each IP
		// kept a single port: address dependent mapping.
		seen := make(map[uint16]struct{})
		for _, p := range byIP {
			seen[p] = struct{}{}
		}
		if len(seen) == len(byIP) {
			return MappingADM
		}
	}
	return MappingAPDM
}

func summarizeRTT(rtts []time.Duration) (min, avg time.Duration) {
	min = rtts[0]
	var sum time.Duration
	for _, r := range rtts {
		if r < min {
			min = r
		}
		sum += r
	}
	return min, sum / time.Duration(len(rtts))
}

func estimateStep(obs []Observation) int {
	ports := make([]int, 0, len(obs))
	for _, o := range obs {
		ports = append(ports, int(o.Mapped.Port()))
	}
	sort.Ints(ports)
	step := 0
	for i := 1; i < len(ports); i++ {
		d := ports[i] - ports[i-1]
		if d > 0 && d < 1024 {
			step = d
			break
		}
	}
	return step
}

// probeFiltering runs the RFC 5780 style change-request tests. It only draws
// conclusions when the server advertised OTHER-ADDRESS; otherwise it reports
// FilterUnknown rather than guessing.
func probeFiltering(ctx context.Context, prober *stunx.Prober, o Observation) Filtering {
	if !o.Other.IsValid() || o.Other == (netip.AddrPort{}) {
		return FilterUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := prober.Binding(ctx, o.Server, true, true); err == nil {
		return FilterEIF
	}
	if _, err := prober.Binding(ctx, o.Server, false, true); err == nil {
		return FilterADF
	}
	return FilterAPDF
}
