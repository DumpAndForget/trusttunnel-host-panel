// Package phrase generates seed-phrase passphrases.
//
// A phrase is DefaultLength (12) distinct words drawn uniformly from the
// 2048-word BIP-39 English list, or however many PANEL_PHRASE_WORDS asks for.
// Distinct words give C(2048,12)·12! orderings ≈ 2^131 of entropy
// — enough that online guessing against the blind index is hopeless, which is
// the actual security boundary (the search-engine cover page is not).
//
// Deliberately NOT a BIP-39 mnemonic: no checksum word. A checksum would give an
// attacker an offline oracle for "is this a structurally valid phrase," and we
// gain nothing from it — the panel stores a keyed blind index, not a wallet seed.
package phrase

import (
	"crypto/rand"
	_ "embed"
	"fmt"
	"math"
	"math/big"
	"strings"
)

//go:embed english.txt
var wordlistRaw string

// Words is the loaded, validated wordlist.
var Words = loadWords()

// Length bounds for a generated phrase. The floor is a policy floor, not a
// wordlist limit: 6 words is ~66 bits, already far past what an online guesser
// can reach against a rate-limited login, and anything shorter starts to matter.
// The ceiling only exists to keep a typo in the environment from producing a
// phrase no one will transcribe.
const (
	MinLength     = 6
	MaxLength     = 24
	DefaultLength = 12
)

func loadWords() []string {
	w := strings.Fields(wordlistRaw)
	if len(w) != 2048 {
		// A wrong list silently weakens every passphrase, so fail hard at
		// package init rather than generate low-entropy phrases.
		panic(fmt.Sprintf("phrase: wordlist must be 2048 words, got %d", len(w)))
	}
	return w
}

// Generate returns a phrase of n distinct words. It draws without replacement:
// repeats would leak into the entropy estimate and, more practically, read as a
// mistake to a user copying the phrase down.
func Generate(n int) (string, error) {
	if n <= 0 || n > len(Words) {
		return "", fmt.Errorf("phrase length %d out of range 1..%d", n, len(Words))
	}

	chosen := make([]string, 0, n)
	seen := make(map[int]bool, n)
	for len(chosen) < n {
		i, err := randIndex(len(Words))
		if err != nil {
			return "", err
		}
		if seen[i] {
			continue // rejection sampling keeps the draw uniform
		}
		seen[i] = true
		chosen = append(chosen, Words[i])
	}
	return strings.Join(chosen, " "), nil
}

// New returns a phrase of DefaultLength words.
func New() (string, error) { return Generate(DefaultLength) }

// randIndex returns a uniform integer in [0, n) using crypto/rand. Uses
// big.Int/rand.Int rather than a modulo of raw bytes, which would bias toward
// low indexes when n does not divide the byte range.
func randIndex(n int) (int, error) {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("random index: %w", err)
	}
	return int(i.Int64()), nil
}

// EntropyBits reports the entropy of an n-word distinct-draw phrase, for docs
// and tests. log2( 2048! / (2048-n)! ) = sum of log2(2048-i).
func EntropyBits(n int) float64 {
	bits := 0.0
	for i := 0; i < n; i++ {
		bits += math.Log2(float64(len(Words) - i))
	}
	return bits
}
