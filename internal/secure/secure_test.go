package secure

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	c, err := New([]byte("shared"), "p2plink|a|b")
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	plain := []byte("a media frame")
	sealed := c.Seal(plain)
	if bytes.Contains(sealed, plain) {
		t.Fatal("plaintext is visible in the sealed packet")
	}
	got, err := c.Open(sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip mismatch: %q", got)
	}
	// Nonces are random, so two seals of the same plaintext must differ.
	if bytes.Equal(sealed, c.Seal(plain)) {
		t.Fatal("nonce is not random")
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	c, _ := New([]byte("shared"), "label")
	sealed := c.Seal([]byte("payload"))
	sealed[len(sealed)-1] ^= 0xff
	if _, err := c.Open(sealed); err == nil {
		t.Fatal("tampered packet was accepted")
	}
	if _, err := c.Open([]byte("short")); err == nil {
		t.Fatal("truncated packet was accepted")
	}
}

func TestLabelBindsTheKey(t *testing.T) {
	a, _ := New([]byte("shared"), "p2plink|a|b")
	b, _ := New([]byte("shared"), "p2plink|b|c")
	sealed := a.Seal([]byte("payload"))
	if _, err := b.Open(sealed); err == nil {
		t.Fatal("a different session label could decrypt the packet")
	}
}

func TestOverhead(t *testing.T) {
	c, _ := New([]byte("shared"), "label")
	if got := len(c.Seal(nil)); got != c.Overhead() {
		t.Fatalf("overhead = %d, sealed empty = %d", c.Overhead(), got)
	}
}
