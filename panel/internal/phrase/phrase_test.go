package phrase

import (
	"math"
	"strings"
	"testing"
)

func TestWordlistIntegrity(t *testing.T) {
	if len(Words) != 2048 {
		t.Fatalf("wordlist has %d words, want 2048", len(Words))
	}
	seen := make(map[string]bool, len(Words))
	for i, w := range Words {
		if w == "" {
			t.Fatalf("empty word at index %d", i)
		}
		if w != strings.ToLower(w) {
			t.Errorf("word %q is not lower-case", w)
		}
		if seen[w] {
			t.Errorf("duplicate word %q", w)
		}
		seen[w] = true
	}
	// Spot-check the canonical BIP-39 boundaries.
	if Words[0] != "abandon" || Words[2047] != "zoo" {
		t.Errorf("boundaries wrong: [0]=%q [2047]=%q", Words[0], Words[2047])
	}
}

func TestGenerateLengthAndDistinct(t *testing.T) {
	for _, n := range []int{1, 12, 24} {
		p, err := Generate(n)
		if err != nil {
			t.Fatal(err)
		}
		words := strings.Fields(p)
		if len(words) != n {
			t.Errorf("Generate(%d) produced %d words", n, len(words))
		}
		seen := map[string]bool{}
		for _, w := range words {
			if seen[w] {
				t.Errorf("Generate(%d) repeated %q", n, w)
			}
			seen[w] = true
		}
	}
}

func TestGenerateRange(t *testing.T) {
	if _, err := Generate(0); err == nil {
		t.Error("Generate(0) should fail")
	}
	if _, err := Generate(len(Words) + 1); err == nil {
		t.Error("Generate(>2048) should fail")
	}
}

// A crude bias check: over many draws every word should appear, and no word
// should dominate. Catches a broken index generator (e.g. modulo bias toward
// low indexes, or a stuck RNG).
func TestGenerateDistribution(t *testing.T) {
	if testing.Short() {
		t.Skip("distribution test skipped in -short")
	}
	counts := make([]int, len(Words))
	index := make(map[string]int, len(Words))
	for i, w := range Words {
		index[w] = i
	}
	const draws = 4000
	for i := 0; i < draws; i++ {
		p, err := Generate(12)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range strings.Fields(p) {
			counts[index[w]]++
		}
	}

	total := draws * 12
	mean := float64(total) / float64(len(Words))
	// Expected mean ≈ 23.4 draws per word. Flag only egregious skew.
	var zero, huge int
	for _, c := range counts {
		if c == 0 {
			zero++
		}
		if float64(c) > mean*3 {
			huge++
		}
	}
	if zero > 0 {
		t.Errorf("%d words never drawn over %d samples — RNG may be biased", zero, total)
	}
	if huge > 0 {
		t.Errorf("%d words drawn >3x the mean — RNG may be biased", huge)
	}
}

func TestEntropyBits(t *testing.T) {
	// 12 distinct words from 2048 ≈ 131 bits. Assert it is comfortably high.
	bits := EntropyBits(12)
	if bits < 130 || bits > 133 {
		t.Errorf("EntropyBits(12) = %.1f, expected ~131", bits)
	}
	// Monotonic in length.
	if EntropyBits(12) <= EntropyBits(11) {
		t.Error("entropy should increase with length")
	}
	// Distinct-draw entropy is below the with-replacement figure (12*11=132).
	if EntropyBits(12) >= 12*math.Log2(2048) {
		t.Error("distinct-draw entropy should be below the with-replacement bound")
	}
}

func TestNewUsesDefaultLength(t *testing.T) {
	p, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Fields(p)) != DefaultLength {
		t.Errorf("New() gave %d words, want %d", len(strings.Fields(p)), DefaultLength)
	}
}
