// Package ttconf renders the four endpoint TOML files from database state.
// It is the source-of-truth → derived-cache boundary.
//
// Two properties are load-bearing and everything here serves them:
//
//   - Byte determinism. The reconciler decides whether to restart the endpoint
//     by hashing the rendered bytes. If identical state produced different bytes
//     (Go map iteration is randomised; TOML marshallers do not promise key
//     order), the hash would differ on every tick and the endpoint would restart
//     in a loop, dropping live tunnels each time. We render with text/template
//     over explicitly ordered slices — never a marshaller.
//
//   - Correct escaping. Generated credentials are safe, but operator-supplied
//     labels and imported values flow into TOML basic strings. A value with a
//     quote or backslash would break out of the string and corrupt (or inject
//     into) a file that panics the endpoint if it fails to parse. tomlStr is the
//     one place a marshaller would have protected us for free, so it is fuzzed.
package ttconf

import (
	"fmt"
	"strings"
)

// tomlBasicString escapes s for use inside a TOML basic (double-quoted) string,
// per the TOML v1.0 spec: backslash and quote are escaped, and control
// characters use the short escapes where defined or \uXXXX otherwise.
//
// It returns the value WITH surrounding quotes, so callers cannot forget them.
func tomlBasicString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			// TOML forbids literal control characters (U+0000–U+001F except the
			// ones above, and U+007F) in basic strings; escape them.
			if r < 0x20 || r == 0x7f {
				b.WriteString(fmt.Sprintf(`\u%04X`, r))
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// tomlStringArray renders a []string as a TOML inline array of escaped basic
// strings, in the given order (order is the caller's responsibility, and is
// preserved so the output stays deterministic).
func tomlStringArray(items []string) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = tomlBasicString(it)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
