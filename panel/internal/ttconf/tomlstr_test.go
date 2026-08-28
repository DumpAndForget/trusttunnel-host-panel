package ttconf

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTomlBasicStringKnownCases(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", `"plain"`},
		{`with"quote`, `"with\"quote"`},
		{`back\slash`, `"back\\slash"`},
		{"tab\there", `"tab\there"`},
		{"new\nline", `"new\nline"`},
		{"", `""`},
		{"unicode ✓", `"unicode ✓"`},
		{"\x00null", `"\u0000null"`},
		{"\x7fdel", `"\u007Fdel"`},
	}
	for _, tc := range cases {
		if got := tomlBasicString(tc.in); got != tc.want {
			t.Errorf("tomlBasicString(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The injection attempt that motivates the escaper: a label crafted to break out
// of its string and inject a new key must not do so.
func TestTomlBasicStringInjectionNeutralised(t *testing.T) {
	evil := `x"` + "\n" + `injected = "yes`
	got := tomlBasicString(evil)
	// The output is a single quoted token: the interior quote and newline are
	// escaped, so no second key can appear.
	if strings.Count(got, "\n") != 0 {
		t.Errorf("newline not escaped: %q", got)
	}
	if !strings.HasPrefix(got, `"`) || !strings.HasSuffix(got, `"`) {
		t.Errorf("not a single quoted token: %q", got)
	}
}

// FuzzTomlBasicString is the property test: whatever the input, the escaped form
// must parse back to exactly the original when embedded as a TOML value. Uses a
// minimal hand-rolled parse of `key = <value>` rather than a TOML library, so the
// test has no dependency the production code lacks — but it exercises the real
// escape rules (quote, backslash, control chars).
func FuzzTomlBasicString(f *testing.F) {
	for _, seed := range []string{
		"plain", `a"b`, `a\b`, "tab\t", "nl\n", "", "✓", "\x00", "\x1f", "\x7f",
		`"; injected = "1`, "multi\nline\nvalue",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		encoded := tomlBasicString(s)

		// Must always be a double-quoted token, whatever the input.
		if len(encoded) < 2 || encoded[0] != '"' || encoded[len(encoded)-1] != '"' {
			t.Fatalf("not quoted: %q -> %q", s, encoded)
		}
		// No unescaped quote or newline may appear in the body, or the value
		// could break out of its string — the injection this escaper prevents.
		body := encoded[1 : len(encoded)-1]
		for i := 0; i < len(body); i++ {
			if body[i] == '\\' {
				i++ // skip the escaped char
				continue
			}
			if body[i] == '"' || body[i] == '\n' {
				t.Fatalf("unescaped %q in body: %q -> %q", body[i], s, encoded)
			}
		}

		// The lossless round-trip guarantee only holds for valid UTF-8: TOML
		// cannot represent invalid UTF-8, and Render rejects it at the boundary
		// (see mustUTF8). Skip the round-trip for such inputs — the quoting
		// invariants above still apply and were just checked.
		if !utf8.ValidString(s) {
			return
		}
		got, ok := decodeTOMLBasic(encoded)
		if !ok {
			t.Fatalf("could not decode our own output: %q -> %q", s, encoded)
		}
		if got != s {
			t.Fatalf("round trip mismatch:\n in:  %q\n out: %q\n enc: %q", s, got, encoded)
		}
	})
}

// decodeTOMLBasic reverses tomlBasicString for the fuzz round trip. Implements
// exactly the escapes the encoder produces.
func decodeTOMLBasic(enc string) (string, bool) {
	if len(enc) < 2 || enc[0] != '"' || enc[len(enc)-1] != '"' {
		return "", false
	}
	body := enc[1 : len(enc)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' {
			// A bare quote inside the body would mean the encoder failed to
			// escape it — reject.
			if c == '"' {
				return "", false
			}
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", false
		}
		switch body[i] {
		case '"':
			b.WriteByte('"')
		case '\\':
			b.WriteByte('\\')
		case 'b':
			b.WriteByte('\b')
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'f':
			b.WriteByte('\f')
		case 'r':
			b.WriteByte('\r')
		case 'u':
			if i+4 >= len(body) {
				return "", false
			}
			var r rune
			for j := 0; j < 4; j++ {
				r = r*16 + rune(hexVal(body[i+1+j]))
			}
			i += 4
			b.WriteRune(r)
		default:
			return "", false
		}
	}
	return b.String(), true
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return 0
}
