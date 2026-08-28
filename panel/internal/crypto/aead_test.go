package crypto

import (
	"bytes"
	"strings"
	"testing"
)

func testKeys(t *testing.T) *Keys {
	t.Helper()
	k, err := DeriveKeys(bytes.Repeat([]byte("k"), 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testField(t *testing.T) *Field {
	t.Helper()
	f, err := NewField(testKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestEncryptRoundTrip(t *testing.T) {
	f := testField(t)
	for _, pt := range []string{"", "user1", "a longer secret with spaces", "🔐 unicode ✓"} {
		blob, err := f.EncryptString(pt, "users", "tt_password", "row-1")
		if err != nil {
			t.Fatal(err)
		}
		got, err := f.DecryptString(blob, "users", "tt_password", "row-1")
		if err != nil {
			t.Fatalf("decrypt %q: %v", pt, err)
		}
		if got != pt {
			t.Errorf("round trip: got %q, want %q", got, pt)
		}
	}
}

// The core security property: a ciphertext must not decrypt anywhere
// other than the exact (table, column, row) it was sealed for. This is what stops
// an attacker with DB write access from moving the admin's credential blob into
// their own row.
func TestAADBindingPreventsRelocation(t *testing.T) {
	f := testField(t)
	blob, err := f.EncryptString("s3cr3t", "users", "tt_password", "row-admin")
	if err != nil {
		t.Fatal(err)
	}

	relocations := []struct{ table, column, row string }{
		{"users", "tt_password", "row-victim"},   // different row
		{"users", "tt_username", "row-admin"},    // different column
		{"sessions", "tt_password", "row-admin"}, // different table
	}
	for _, r := range relocations {
		if _, err := f.DecryptString(blob, r.table, r.column, r.row); err == nil {
			t.Errorf("ciphertext wrongly decrypted at %s.%s/%s", r.table, r.column, r.row)
		}
	}

	// Sanity: the original coordinates still work.
	if _, err := f.DecryptString(blob, "users", "tt_password", "row-admin"); err != nil {
		t.Errorf("original coordinates failed: %v", err)
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	f := testField(t)
	blob, _ := f.EncryptString("value", "users", "label", "row-1")

	for _, pos := range []int{0, len(blob) / 2, len(blob) - 1} {
		bad := append([]byte(nil), blob...)
		bad[pos] ^= 0x01
		if _, err := f.DecryptString(bad, "users", "label", "row-1"); err == nil {
			t.Errorf("flipping byte %d was not detected", pos)
		}
	}
}

func TestNonceUniqueness(t *testing.T) {
	f := testField(t)
	seen := make(map[string]bool)
	// Same plaintext, same coordinates, many times: outputs must all differ, or
	// the nonce is being reused.
	for i := 0; i < 1000; i++ {
		blob, err := f.EncryptString("constant", "users", "label", "row-1")
		if err != nil {
			t.Fatal(err)
		}
		nonce := string(blob[:24])
		if seen[nonce] {
			t.Fatal("nonce collision within 1000 encryptions")
		}
		seen[nonce] = true
	}
}

func TestNilIsNotEmpty(t *testing.T) {
	f := testField(t)
	// NULL column: nil in, nil out — distinct from an encrypted empty string.
	blob, err := f.Encrypt(nil, "users", "label", "row-1")
	if err != nil || blob != nil {
		t.Fatalf("nil plaintext should give nil blob, got %v, %v", blob, err)
	}
	got, err := f.Decrypt(nil, "users", "label", "row-1")
	if err != nil || got != nil {
		t.Fatalf("nil blob should give nil plaintext, got %v, %v", got, err)
	}

	// Empty string is a value and must survive as one.
	blob, _ = f.EncryptString("", "users", "label", "row-1")
	if blob == nil {
		t.Fatal("empty string should encrypt to a non-nil blob")
	}
}

func TestDecryptErrorIsVague(t *testing.T) {
	f := testField(t)
	blob, _ := f.EncryptString("secret-plaintext", "users", "label", "row-1")
	_, err := f.DecryptString(blob, "users", "label", "wrong-row")
	if err == nil {
		t.Fatal("expected failure")
	}
	// The error must never leak the plaintext or the cause.
	if strings.Contains(err.Error(), "secret-plaintext") {
		t.Error("error leaked plaintext")
	}
}

func TestAADInjectionResistance(t *testing.T) {
	// The length-prefixed AAD must make ("ab","c") and ("a","bc") distinct, or a
	// crafted table/column pair could alias another.
	a := AAD("ab", "c", "row")
	b := AAD("a", "bc", "row")
	if bytes.Equal(a, b) {
		t.Error("AAD collision between different field coordinates")
	}
}
