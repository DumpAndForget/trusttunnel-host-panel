package deeplink

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden vector was emitted by the real trusttunnel_endpoint v1.0.33
// (`--client_config=alice -a tt.example.com:8443 -f deeplink`) for a config with
// username "alice", password "s3cretpass", hostname "tt.example.com". Testing our
// codec against the actual binary's output is a strong oracle for correctness.
func loadGolden(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "golden_alice.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// Our decoder reads the real binary's output, and re-encoding every entry
// reproduces the exact bytes — proving the varint framing (including the 2-byte
// length on the ~800-byte certificate) and value passthrough match byte-for-byte.
func TestGoldenFramingRoundTrips(t *testing.T) {
	uri := loadGolden(t)
	entries, err := DecodeURI(uri)
	if err != nil {
		t.Fatalf("DecodeURI: %v", err)
	}

	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(uri, URIPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var reencoded []byte
	for _, e := range entries {
		reencoded = appendTLV(reencoded, e.Tag, e.Value)
	}
	if !bytes.Equal(reencoded, payload) {
		t.Error("re-encoding the decoded golden entries did not reproduce the original bytes")
	}
}

// The decoded golden fields carry the values the endpoint was given, proving the
// tag assignments and UTF-8 value encoding.
func TestGoldenFieldValues(t *testing.T) {
	entries, err := DecodeURI(loadGolden(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[uint64]string{}
	for _, e := range entries {
		if e.Tag == TagAddresses { // repeatable — keep the last for this check
			got[e.Tag] = string(e.Value)
			continue
		}
		got[e.Tag] = string(e.Value)
	}
	if v := entries[0]; v.Tag != TagVersion || len(v.Value) != 1 || v.Value[0] != Version {
		t.Errorf("first entry = tag 0x%02x %v, want version=1", v.Tag, v.Value)
	}
	for tag, want := range map[uint64]string{
		TagHostname:  "tt.example.com",
		TagUsername:  "alice",
		TagPassword:  "s3cretpass",
		TagAddresses: "tt.example.com:8443",
	} {
		if got[tag] != want {
			t.Errorf("tag 0x%02x = %q, want %q", tag, got[tag], want)
		}
	}
}

func TestConfigURIRoundTrip(t *testing.T) {
	c := Config{
		Hostname:           "tt.example.com",
		Addresses:          []string{"tt.example.com:8443", "203.0.113.10:443"},
		CustomSNI:          "www.microsoft.com",
		Username:           "E-WENMipAkddXbIA",
		Password:           "nfAxTz6naZqDrA_pIZk6dDqe5tCcyEMxOjO66CVEjzE",
		QUIC:               true,
		ClientRandomPrefix: "aabbcc",
		Name:               "My VPN",
	}
	entries, err := DecodeURI(c.URI())
	if err != nil {
		t.Fatalf("DecodeURI(own): %v", err)
	}

	// Collect for comparison.
	var addrs []string
	fields := map[uint64]string{}
	for _, e := range entries {
		if e.Tag == TagAddresses {
			addrs = append(addrs, string(e.Value))
			continue
		}
		fields[e.Tag] = string(e.Value)
	}
	if fields[TagHostname] != c.Hostname || fields[TagUsername] != c.Username ||
		fields[TagPassword] != c.Password || fields[TagCustomSNI] != c.CustomSNI ||
		fields[TagClientRandomPrefix] != c.ClientRandomPrefix || fields[TagName] != c.Name {
		t.Errorf("round-trip field mismatch: %v", fields)
	}
	if len(addrs) != 2 || addrs[0] != c.Addresses[0] || addrs[1] != c.Addresses[1] {
		t.Errorf("addresses round-trip = %v, want %v", addrs, c.Addresses)
	}
	// upstream_protocol reflects QUIC.
	for _, e := range entries {
		if e.Tag == TagUpstreamProtocol {
			if len(e.Value) != 1 || e.Value[0] != ProtocolHTTP3 {
				t.Errorf("upstream_protocol = %v, want HTTP/3", e.Value)
			}
		}
	}
}

// A profile with QUIC off advertises HTTP/2, and optional fields are omitted.
func TestEncodeOmitsOptionalAndPicksHTTP2(t *testing.T) {
	c := Config{Hostname: "h", Addresses: []string{"h:443"}, Username: "u", Password: "p"}
	entries, err := Decode(c.Encode())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[uint64]bool{}
	for _, e := range entries {
		seen[e.Tag] = true
		if e.Tag == TagUpstreamProtocol && e.Value[0] != ProtocolHTTP2 {
			t.Error("QUIC off should advertise HTTP/2")
		}
	}
	for _, tag := range []uint64{TagCustomSNI, TagClientRandomPrefix, TagName} {
		if seen[tag] {
			t.Errorf("optional tag 0x%02x emitted when empty", tag)
		}
	}
	// Never embeds a certificate (unlike the endpoint) — keeps the QR small.
	if seen[TagCertificate] {
		t.Error("panel deep link must not embed the certificate")
	}
}

func TestVarintEncodings(t *testing.T) {
	// Boundary values across the four QUIC widths.
	for _, v := range []uint64{0, 63, 64, 16383, 16384, 1 << 29, 1 << 30, 1 << 61} {
		got := appendVarint(nil, v)
		back, n, err := readVarint(got, 0)
		if err != nil || back != v || n != len(got) {
			t.Errorf("varint %d: round-trip got %d (n=%d, len=%d) err=%v", v, back, n, len(got), err)
		}
	}
	// 791 (the golden cert length) must be the 2-byte form 0x43 0x17.
	if got := appendVarint(nil, 791); !bytes.Equal(got, []byte{0x43, 0x17}) {
		t.Errorf("varint(791) = % x, want 43 17", got)
	}
}
