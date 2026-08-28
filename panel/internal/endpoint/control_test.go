package endpoint

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFirstUsername(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
		wantOK  bool
	}{
		{
			name: "single client",
			content: "# header\n\n[[client]]\n" +
				"username = \"abc-DEF_123\"\npassword = \"secret\"\n",
			want:   "abc-DEF_123",
			wantOK: true,
		},
		{
			name: "first of many is returned",
			content: "[[client]]\nusername = \"first\"\npassword = \"p1\"\n\n" +
				"[[client]]\nusername = \"second\"\npassword = \"p2\"\n",
			want:   "first",
			wantOK: true,
		},
		{
			name:    "no client",
			content: "# just a header, no [[client]] blocks\n",
			want:    "",
			wantOK:  false,
		},
		{
			name:    "empty file",
			content: "",
			want:    "",
			wantOK:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "credentials.toml")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, ok := firstUsername(path)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("firstUsername = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// A missing file is not an error — it yields (\"\", false) so Validate falls back
// to the configured ProbeClient rather than crashing.
func TestFirstUsernameMissingFile(t *testing.T) {
	got, ok := firstUsername(filepath.Join(t.TempDir(), "does-not-exist.toml"))
	if ok || got != "" {
		t.Errorf("missing file = (%q, %v), want (\"\", false)", got, ok)
	}
}

// probeClient prefers a client from the live file and falls back to the
// configured name only when the file yields nothing.
func TestProbeClientPrefersLiveFile(t *testing.T) {
	dir := t.TempDir()
	c := &Control{ConfigDir: dir, ProbeClient: "fallback-user"}

	if got := c.probeClient(); got != "fallback-user" {
		t.Errorf("no file: probeClient = %q, want fallback", got)
	}

	path := filepath.Join(dir, "credentials.toml")
	if err := os.WriteFile(path,
		[]byte("[[client]]\nusername = \"live-user\"\npassword = \"x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := c.probeClient(); got != "live-user" {
		t.Errorf("with file: probeClient = %q, want live-user", got)
	}
}
