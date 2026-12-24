// Package secure is the media encryption of the session kernel: AES-256-GCM
// with a key derived from the shared secret and a per-session label.
//
// The relay and the signalling server only ever see ciphertext, which is what
// lets the relay stay a dumb, stateless forwarder: it cannot inspect or buffer
// payloads, so it has nothing worth keeping.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	nonceSize = 12
	keySize   = 32
)

// ErrShort means the packet was truncated before it could carry a nonce.
var ErrShort = errors.New("secure: packet too short")

// Cipher seals and opens session payloads.
type Cipher struct {
	aead cipher.AEAD
	tag  []byte
}

// New derives a session cipher. The label binds the key to one session, so two
// sessions that share a secret still cannot read each other's traffic.
func New(secret []byte, label string) (*Cipher, error) {
	h := sha256.New()
	h.Write(secret)
	h.Write([]byte{0})
	h.Write([]byte(label))
	key := h.Sum(nil)

	block, err := aes.NewCipher(key[:keySize])
	if err != nil {
		return nil, fmt.Errorf("secure: cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("secure: gcm: %w", err)
	}
	return &Cipher{aead: aead, tag: []byte(label)}, nil
}

// Overhead is nonce plus tag, i.e. how much larger a sealed packet is.
func (c *Cipher) Overhead() int { return nonceSize + c.aead.Overhead() }

// Seal returns nonce||ciphertext||tag.
func (c *Cipher) Seal(plain []byte) []byte {
	out := make([]byte, nonceSize, nonceSize+len(plain)+c.aead.Overhead())
	if _, err := rand.Read(out[:nonceSize]); err != nil {
		// A failing system RNG is unrecoverable for a security primitive.
		panic("secure: no entropy: " + err.Error())
	}
	return c.aead.Seal(out, out[:nonceSize], plain, c.tag)
}

// Open reverses Seal.
func (c *Cipher) Open(b []byte) ([]byte, error) {
	if len(b) < nonceSize+c.aead.Overhead() {
		return nil, ErrShort
	}
	plain, err := c.aead.Open(nil, b[:nonceSize], b[nonceSize:], c.tag)
	if err != nil {
		return nil, err
	}
	return plain, nil
}
