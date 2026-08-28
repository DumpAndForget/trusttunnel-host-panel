package crypto

import (
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Field encrypts a single database column value with XChaCha20-Poly1305.
//
// XChaCha20 (not ChaCha20) is chosen for its 24-byte nonce: at that width a
// random nonce per encryption has a negligible collision probability, so we do
// not have to maintain a counter or worry about nonce reuse across restarts and
// replicas. Wire format is:
//
//	nonce (24) || ciphertext || tag (16)
//
// AAD binds every ciphertext to WHERE it lives — table, column, and row id (see
// AAD). A stolen ciphertext therefore cannot be moved to another row or column:
// decryption there computes a different AAD and the tag check fails. This closes
// the "swap the admin's row into a user's row" class of attack that plain
// encryption leaves open.
type Field struct {
	aead interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
		NonceSize() int
		Overhead() int
	}
}

// NewField builds the field cipher from the derived key.
func NewField(k *Keys) (*Field, error) {
	aead, err := chacha20poly1305.NewX(k.fieldEnc)
	if err != nil {
		return nil, fmt.Errorf("init XChaCha20-Poly1305: %w", err)
	}
	return &Field{aead: aead}, nil
}

// AAD is the additional authenticated data binding a ciphertext to its location.
// It is authenticated but not encrypted, and must be reconstructable at decrypt
// time from the row's own coordinates.
func AAD(table, column, rowID string) []byte {
	// Length-prefixed join so ("ab","c",…) and ("a","bc",…) cannot collide.
	return []byte(fmt.Sprintf("%d:%s|%d:%s|%d:%s",
		len(table), table, len(column), column, len(rowID), rowID))
}

// Encrypt seals plaintext for storage at (table, column, rowID).
//
// A nil plaintext is preserved as nil — a NULL column stays NULL rather than
// becoming an encrypted empty string, so "no value" and "empty value" remain
// distinguishable after a round trip.
func (f *Field) Encrypt(plaintext []byte, table, column, rowID string) ([]byte, error) {
	if plaintext == nil {
		return nil, nil
	}
	nonce := make([]byte, f.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	// Seal appends to nonce, so the nonce prefixes the output for free.
	return f.aead.Seal(nonce, nonce, plaintext, AAD(table, column, rowID)), nil
}

// EncryptString is a convenience wrapper. An empty string still encrypts (it is
// a value); use a nil []byte via Encrypt for NULL.
func (f *Field) EncryptString(s, table, column, rowID string) ([]byte, error) {
	return f.Encrypt([]byte(s), table, column, rowID)
}

// Decrypt opens a stored value. It fails if the ciphertext was written for a
// different (table, column, rowID) — that is the binding working as intended,
// not a spurious error.
func (f *Field) Decrypt(blob []byte, table, column, rowID string) ([]byte, error) {
	if blob == nil {
		return nil, nil
	}
	ns := f.aead.NonceSize()
	if len(blob) < ns+f.aead.Overhead() {
		return nil, fmt.Errorf("ciphertext too short for column %s.%s", table, column)
	}
	nonce, ct := blob[:ns], blob[ns:]
	pt, err := f.aead.Open(nil, nonce, ct, AAD(table, column, rowID))
	if err != nil {
		// Deliberately vague: never echo which of key/AAD/tampering failed, and
		// never include the ciphertext. Callers log the column, not the cause.
		return nil, fmt.Errorf("decrypt %s.%s: authentication failed", table, column)
	}
	return pt, nil
}

// DecryptString is the string counterpart to Decrypt. A NULL column returns "".
func (f *Field) DecryptString(blob []byte, table, column, rowID string) (string, error) {
	pt, err := f.Decrypt(blob, table, column, rowID)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
