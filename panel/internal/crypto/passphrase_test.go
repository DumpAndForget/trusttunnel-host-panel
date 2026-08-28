package crypto

import (
	"bytes"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct{ in, want string }{
		{"correct horse battery staple", "correct horse battery staple"},
		{"  Correct   Horse  ", "correct horse"},
		{"CoRReCT\tHoRSe\nBattery", "correct horse battery"},
		{"café", "café"},
		{"", ""},
		{"   ", ""},
	}
	for _, tc := range cases {
		if got := Normalize(tc.in); got != tc.want {
			t.Errorf("Normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A phrase typed with different casing/spacing/Unicode form must map to the same
// blind index, or a user who logs in once cannot log in again.
func TestNormalizeStableForBlindIndex(t *testing.T) {
	k := testKeys(t)
	base := k.BlindIndex("correct horse battery staple")
	for _, variant := range []string{
		"CORRECT HORSE BATTERY STAPLE",
		"  correct   horse   battery   staple  ",
		"Correct\tHorse\nBattery Staple",
	} {
		if !bytes.Equal(base, k.BlindIndex(variant)) {
			t.Errorf("blind index differs for variant %q", variant)
		}
	}
}

func TestBlindIndexIsKeyed(t *testing.T) {
	k1, _ := DeriveKeys(bytes.Repeat([]byte("a"), 32))
	k2, _ := DeriveKeys(bytes.Repeat([]byte("b"), 32))
	// Different salts must yield different indexes for the same phrase, or a
	// stolen dump from one deployment would be usable against another.
	if bytes.Equal(k1.BlindIndex("same phrase"), k2.BlindIndex("same phrase")) {
		t.Error("blind index is not actually keyed by the salt")
	}
	// Different phrases under one key must differ (sanity).
	if bytes.Equal(k1.BlindIndex("phrase one"), k1.BlindIndex("phrase two")) {
		t.Error("distinct phrases collided")
	}
}

func TestArgon2RoundTrip(t *testing.T) {
	fast := Argon2Params{Time: 1, MemoryK: 8 * 1024, Threads: 1, KeyLen: 32}
	enc, err := HashPassphrase("correct horse battery staple", fast)
	if err != nil {
		t.Fatal(err)
	}
	ok, _, err := VerifyPassphrase("correct horse battery staple", enc)
	if err != nil || !ok {
		t.Fatalf("verify should succeed: ok=%v err=%v", ok, err)
	}
	ok, _, _ = VerifyPassphrase("wrong phrase entirely", enc)
	if ok {
		t.Error("verify accepted a wrong phrase")
	}
}

func TestArgon2VerifyUsesNormalization(t *testing.T) {
	fast := Argon2Params{Time: 1, MemoryK: 8 * 1024, Threads: 1, KeyLen: 32}
	enc, _ := HashPassphrase("Correct Horse", fast)
	// Stored under mixed case; must verify against the normalized variant, since
	// HashPassphrase and VerifyPassphrase both normalize.
	ok, _, _ := VerifyPassphrase("correct   horse", enc)
	if !ok {
		t.Error("normalization not applied consistently across hash and verify")
	}
}

func TestArgon2RehashSignal(t *testing.T) {
	weak := Argon2Params{Time: 1, MemoryK: 8 * 1024, Threads: 1, KeyLen: 32}
	enc, _ := HashPassphrase("phrase", weak)
	ok, rehash, _ := VerifyPassphrase("phrase", enc)
	if !ok {
		t.Fatal("verify failed")
	}
	if !rehash {
		t.Error("a hash below DefaultArgon2 cost should signal needsRehash")
	}
}

func TestArgon2EncodingIsPHC(t *testing.T) {
	enc, _ := HashPassphrase("x", Argon2Params{Time: 1, MemoryK: 8 * 1024, Threads: 1, KeyLen: 32})
	if enc[:len("$argon2id$")] != "$argon2id$" {
		t.Errorf("not PHC format: %q", enc)
	}
	// A distinct salt per call means identical inputs yield distinct encodings.
	enc2, _ := HashPassphrase("x", Argon2Params{Time: 1, MemoryK: 8 * 1024, Threads: 1, KeyLen: 32})
	if enc == enc2 {
		t.Error("per-row salt not applied: identical hashes")
	}
}

func TestDecodeArgon2Rejects(t *testing.T) {
	for _, bad := range []string{
		"", "notahash", "$argon2i$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=99$m=8,t=1,p=1$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=8,t=1$c2FsdA$aGFzaA",
	} {
		if _, _, _, err := decodeArgon2(bad); err == nil {
			t.Errorf("decodeArgon2(%q) should have failed", bad)
		}
	}
}

func TestKeyCheckDistinctPerSalt(t *testing.T) {
	k1, _ := DeriveKeys(bytes.Repeat([]byte("a"), 32))
	k2, _ := DeriveKeys(bytes.Repeat([]byte("b"), 32))
	if bytes.Equal(k1.KeyCheck(), k2.KeyCheck()) {
		t.Error("key-check value should differ per salt")
	}
	// Stable for a given salt, so the start-up comparison is meaningful.
	k1b, _ := DeriveKeys(bytes.Repeat([]byte("a"), 32))
	if !bytes.Equal(k1.KeyCheck(), k1b.KeyCheck()) {
		t.Error("key-check value should be stable for one salt")
	}
}

// Every derived key must be independent — no two purposes share bytes.
func TestDerivedKeysAreDistinct(t *testing.T) {
	k := testKeys(t)
	keys := map[string][]byte{
		"fieldEnc":   k.fieldEnc,
		"blindIndex": k.blindIndex,
		"session":    k.session,
		"keyCheck":   k.keyCheck,
	}
	for n1, v1 := range keys {
		if len(v1) != 32 {
			t.Errorf("%s is %d bytes, want 32", n1, len(v1))
		}
		for n2, v2 := range keys {
			if n1 != n2 && bytes.Equal(v1, v2) {
				t.Errorf("%s and %s are identical", n1, n2)
			}
		}
	}
}

func TestDeriveKeysRejectsShortSecret(t *testing.T) {
	if _, err := DeriveKeys([]byte("too short")); err == nil {
		t.Error("expected rejection of a short master secret")
	}
}
