package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"hash"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

// The login problem: there is no username, so the panel must find a
// user from a passphrase alone. Running Argon2id against every row would be an
// O(n) CPU-exhaustion vector. The blind index solves it — an O(1), indexable,
// keyed lookup — while Argon2id remains as the actual verifier on the single
// candidate row.

// Normalize canonicalises a passphrase so trivial input differences (case,
// spacing, Unicode form) do not change identity. It MUST be applied identically
// before both BlindIndex and the Argon2id verifier, or a phrase that logs in
// once will fail the next time it is typed slightly differently.
//
//	NFKC → lower-case → collapse internal whitespace → trim
//
// (NFKD was considered and rejected; NFKC is the correct choice — it composes
// compatibility characters to a canonical form, giving the same stability
// without expanding ligatures into multiple code points.)
func Normalize(phrase string) string {
	s := norm.NFKC.String(phrase)
	s = strings.ToLower(s)
	fields := strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) })
	return strings.Join(fields, " ")
}

// BlindIndex is HMAC-SHA256(K_idx, Normalize(phrase)).
//
// Stored UNIQUE and indexed for an O(1) candidate lookup. Because K_idx never
// touches the database, a stolen dump cannot even compute the index for a
// guessed phrase, let alone invert it. This is a keyed index, not a password
// hash: its security rests on the key's secrecy, which is why Argon2id still
// guards the actual verification.
func (k *Keys) BlindIndex(phrase string) []byte {
	m := k.blindIndexHMAC()
	m.Write([]byte(Normalize(phrase)))
	return m.Sum(nil)
}

func hmacSHA256(key []byte) hash.Hash { return hmac.New(sha256.New, key) }

// Argon2id parameters. Tuned for interactive login latency on a modest VPS while
// staying within the OWASP-recommended envelope. The parameters are stored in
// the encoded verifier, so raising them later re-hashes on next login without a
// migration.
type Argon2Params struct {
	Time    uint32
	MemoryK uint32 // in KiB
	Threads uint8
	KeyLen  uint32
}

// DefaultArgon2 is deliberately conservative: 64 MiB and 3 passes. The blind
// index already makes online guessing hopeless, so Argon2id here is
// defence-in-depth for the narrow case where K_idx leaks but K_enc does not.
var DefaultArgon2 = Argon2Params{Time: 3, MemoryK: 64 * 1024, Threads: 4, KeyLen: 32}

// HashPassphrase returns a PHC-format ($argon2id$...) verifier string. The
// per-row salt is random, so two users with the same passphrase (which the
// unique blind index already forbids) would still get different verifiers.
func HashPassphrase(phrase string, p Argon2Params) (string, error) {
	salt := make([]byte, 16)
	if err := randRead(salt); err != nil {
		return "", err
	}
	return encodeArgon2(argonHash(phrase, salt, p), salt, p), nil
}

// VerifyPassphrase checks a phrase against a stored verifier in constant time.
//
// It re-derives the parameters and salt from the encoded string, so a verifier
// written under old parameters still validates after DefaultArgon2 is raised.
func VerifyPassphrase(phrase, encoded string) (ok bool, needsRehash bool, err error) {
	hash, salt, p, err := decodeArgon2(encoded)
	if err != nil {
		return false, false, err
	}
	got := argonHash(phrase, salt, p)
	if subtle.ConstantTimeCompare(got, hash) != 1 {
		return false, false, nil
	}
	// Signal a rehash if the stored cost is below current policy.
	rehash := p.Time < DefaultArgon2.Time || p.MemoryK < DefaultArgon2.MemoryK
	return true, rehash, nil
}

func argonHash(phrase string, salt []byte, p Argon2Params) []byte {
	return argon2.IDKey([]byte(Normalize(phrase)), salt, p.Time, p.MemoryK, p.Threads, p.KeyLen)
}

// DummyVerify performs an Argon2id computation with no early exit, for the login
// miss path. A blind-index miss must still cost the same wall-clock time as a
// hit, or the response time becomes an oracle for "this is a real passphrase".
// The result is intentionally discarded.
func (k *Keys) DummyVerify(phrase string) {
	// A fixed salt is fine: the point is to spend the CPU time, not to store
	// anything. Uses the live parameters so the cost tracks a real verify.
	salt := k.keyCheck[:16] // stable, non-secret-relevant bytes
	_ = argonHash(phrase, salt, DefaultArgon2)
}
