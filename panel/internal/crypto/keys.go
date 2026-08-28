// Package crypto implements the panel's key hierarchy and field encryption.
//
// Everything derives from PANEL_SALT via HKDF. Nothing derived is ever
// persisted: the database holds only ciphertext, blind indexes, and Argon2id
// verifiers, none of which can be produced or inverted without the salt. Lose
// the salt and the data is gone — which is the point, and is stated loudly in
// the docs and enforced by the key-check value (see KeyCheck).
package crypto

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
	"hash"
)

// Domain-separation labels. Each key is derived for exactly one purpose so that
// a weakness or leak of one cannot be transferred to another. Never reuse a
// label for a new purpose; add a new one.
const (
	infoMaster     = "master"
	infoFieldEnc   = "field-encryption"
	infoBlindIndex = "blind-index"
	infoSession    = "session"
	infoKeyCheck   = "key-check"

	// Salt for the top-level extract step. Versioned so a future migration to a
	// new hierarchy can coexist with v1 rather than silently colliding.
	hkdfSalt = "tt-panel-v1"

	keyLen = 32
)

// Keys is the derived key material. Held in memory for the process lifetime and
// never written anywhere.
type Keys struct {
	fieldEnc   []byte // XChaCha20-Poly1305 key
	blindIndex []byte // HMAC-SHA256 key for lookup indexes
	session    []byte // HMAC key for session-cookie MACs
	keyCheck   []byte // proves a DB was created under this salt
}

// DeriveKeys builds the hierarchy from the master secret.
//
//	MK    = HKDF-Extract(salt=hkdfSalt, ikm=masterSecret)
//	K_x   = HKDF-Expand(MK, info=label, keyLen)
//
// Using Extract once and Expand per label is the standard HKDF shape and means
// the individual keys are independent pseudorandom outputs even though they
// share one input.
func DeriveKeys(masterSecret []byte) (*Keys, error) {
	if len(masterSecret) < 32 {
		// config.Load already enforces this; the redundant guard keeps the
		// crypto layer safe to call in isolation and in tests.
		return nil, fmt.Errorf("master secret must be at least 32 bytes, got %d", len(masterSecret))
	}

	prk, err := hkdf.Extract(sha256.New, masterSecret, []byte(hkdfSalt))
	if err != nil {
		return nil, fmt.Errorf("hkdf extract: %w", err)
	}
	expand := func(info string) ([]byte, error) {
		return hkdf.Expand(sha256.New, prk, mkInfo(info), keyLen)
	}

	k := &Keys{}
	for _, d := range []struct {
		info string
		dst  *[]byte
	}{
		{infoFieldEnc, &k.fieldEnc},
		{infoBlindIndex, &k.blindIndex},
		{infoSession, &k.session},
		{infoKeyCheck, &k.keyCheck},
	} {
		b, err := expand(d.info)
		if err != nil {
			return nil, fmt.Errorf("hkdf expand %q: %w", d.info, err)
		}
		*d.dst = b
	}
	return k, nil
}

// mkInfo namespaces every Expand under the master label, so the info strings are
// structurally distinct from any future top-level use of the same words.
func mkInfo(info string) string {
	return infoMaster + "/" + info
}

// BlindIndexKey returns the HMAC key for computing lookup indexes.
func (k *Keys) BlindIndexKey() []byte { return k.blindIndex }

// SessionKey returns the HMAC key for session-cookie MACs.
func (k *Keys) SessionKey() []byte { return k.session }

// NewHMAC returns a keyed HMAC-SHA256 constructor bound to the blind-index key.
func (k *Keys) blindIndexHMAC() hash.Hash { return hmacSHA256(k.blindIndex) }

// KeyCheck is a public, non-secret value stored once at database initialisation.
// On every later start the panel recomputes it and compares: a mismatch means
// the salt does not match the one the database was built with, so the panel
// refuses to run rather than silently writing ciphertext no one can ever read
// back.
//
// It is safe to store in plaintext: it is an HKDF output under a dedicated
// label, revealing nothing about the other keys.
func (k *Keys) KeyCheck() []byte {
	out := make([]byte, len(k.keyCheck))
	copy(out, k.keyCheck)
	return out
}
