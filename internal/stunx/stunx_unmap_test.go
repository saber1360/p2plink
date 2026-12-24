package stunx

import (
	"net/netip"
	"testing"
	"time"
)

// A dual-stack socket reports an IPv4 mapping as ::ffff:a.b.c.d. If that is not
// unmapped, every LAN check downstream fails and a same-host path is treated as
// WAN traffic, which is exactly the bug this guards.
func TestDecodeUnmapsIPv4InIPv6(t *testing.T) {
	req, err := NewBindingRequest(false, false)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	mapped := netip.MustParseAddrPort("[::ffff:192.168.1.7]:54321")
	resp := &Message{
		Type:          TypeBindingResponse,
		TransactionID: req.TransactionID,
		Attrs: []Attr{{
			Type:  attrXorMappedAddress,
			Value: xorAddrValue(mapped, req.TransactionID),
		}},
	}
	res := DecodeBindingResponse(resp, netip.MustParseAddrPort("1.2.3.4:3478"), 3*time.Millisecond)
	if got, want := res.Mapped.String(), "192.168.1.7:54321"; got != want {
		t.Fatalf("mapped = %s, want %s", got, want)
	}
	if !res.Mapped.Addr().Is4() {
		t.Fatalf("mapped address is still 4-in-6: %s", res.Mapped)
	}
}
