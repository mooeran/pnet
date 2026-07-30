package pki

// ecies.go provides ECIES encryption/decryption using X25519 ECDH + AES-256-GCM.
//
// Keys are derived deterministically from Ed25519 private keys via the standard
// "clamp-and-hash" approach: the Ed25519 seed is hashed with SHA-512 and the
// first 32 bytes are used as the X25519 scalar, matching RFC 7748 §5.
//
// Ciphertext wire format (all concatenated):
//
//	ephemeralPub (32 bytes) | nonce (12 bytes) | ciphertext+tag
//
// This format has no framing header; the length of ciphertext+tag is inferred
// from the total blob length minus the 44-byte prefix.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

const (
	x25519PubLen   = 32
	aesgcmNonceLen = 12
	eciesOverhead  = x25519PubLen + aesgcmNonceLen // 44 bytes
)

// DeriveX25519FromEd25519 derives an X25519 key pair deterministically from
// an Ed25519 private key.  The same seed always produces the same X25519 key.
// Returns (x25519PrivKey[32], x25519PubKey[32]).
func DeriveX25519FromEd25519(edPriv ed25519.PrivateKey) (priv [32]byte, pub [32]byte, err error) {
	if len(edPriv) != ed25519.PrivateKeySize {
		err = fmt.Errorf("ecies: invalid ed25519 private key length %d", len(edPriv))
		return
	}
	// Ed25519 seed is the first 32 bytes of the 64-byte private key representation.
	seed := edPriv.Seed()
	h := sha512.Sum512(seed)
	// Clamp per RFC 7748 §5.
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	copy(priv[:], h[:32])
	curve25519.ScalarBaseMult(&pub, &priv)
	return
}

// ECIESEncrypt encrypts plaintext for the recipient identified by their X25519
// public key (32 bytes).  The returned blob is self-contained and includes the
// ephemeral public key and nonce.
func ECIESEncrypt(recipientX25519Pub []byte, plaintext []byte) ([]byte, error) {
	if len(recipientX25519Pub) != x25519PubLen {
		return nil, fmt.Errorf("ecies: recipient public key must be 32 bytes, got %d", len(recipientX25519Pub))
	}

	// Generate ephemeral X25519 key pair.
	var ephPriv [32]byte
	if _, err := rand.Read(ephPriv[:]); err != nil {
		return nil, fmt.Errorf("ecies: generate ephemeral key: %w", err)
	}
	// Clamp ephemeral scalar per RFC 7748 §5.
	ephPriv[0] &= 248
	ephPriv[31] &= 127
	ephPriv[31] |= 64

	var ephPub [32]byte
	curve25519.ScalarBaseMult(&ephPub, &ephPriv)

	var recipPub [32]byte
	copy(recipPub[:], recipientX25519Pub)

	// ECDH to derive shared secret.
	shared, err := curve25519.X25519(ephPriv[:], recipPub[:])
	if err != nil {
		return nil, fmt.Errorf("ecies: x25519 ecdh: %w", err)
	}

	// Derive AES-256 key from shared secret via SHA-512.
	keyMaterial := sha512.Sum512(shared)
	aesKey := keyMaterial[:32]

	// AES-256-GCM encrypt.
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("ecies: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("ecies: create gcm: %w", err)
	}
	nonce := make([]byte, aesgcmNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("ecies: generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	// Assemble blob: ephPub || nonce || ciphertext+tag
	blob := make([]byte, 0, eciesOverhead+len(ciphertext))
	blob = append(blob, ephPub[:]...)
	blob = append(blob, nonce...)
	blob = append(blob, ciphertext...)
	return blob, nil
}

// ECIESDecrypt decrypts a blob produced by ECIESEncrypt using the recipient's
// Ed25519 private key (from which the X25519 key is derived).
func ECIESDecrypt(edPriv ed25519.PrivateKey, blob []byte) ([]byte, error) {
	if len(blob) < eciesOverhead+16 { // 16 = AES-GCM tag minimum
		return nil, fmt.Errorf("ecies: blob too short (%d bytes)", len(blob))
	}

	privKey, _, err := DeriveX25519FromEd25519(edPriv)
	if err != nil {
		return nil, fmt.Errorf("ecies: derive x25519 key: %w", err)
	}

	var ephPub [32]byte
	copy(ephPub[:], blob[:x25519PubLen])

	nonce := blob[x25519PubLen : x25519PubLen+aesgcmNonceLen]
	ciphertext := blob[eciesOverhead:]

	// ECDH.
	shared, err := curve25519.X25519(privKey[:], ephPub[:])
	if err != nil {
		return nil, fmt.Errorf("ecies: x25519 ecdh: %w", err)
	}

	keyMaterial := sha512.Sum512(shared)
	aesKey := keyMaterial[:32]

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, fmt.Errorf("ecies: create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("ecies: create gcm: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("ecies: decrypt: %w", err)
	}
	return plaintext, nil
}
