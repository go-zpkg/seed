package seed

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckTreeHead(t *testing.T) {
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	mk := func(head string) string {
		d := t.TempDir()
		if err := os.MkdirAll(filepath.Join(d, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		if head != "" {
			if err := os.WriteFile(filepath.Join(d, ".git", "HEAD"), []byte(head), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	for _, c := range []struct {
		name, head, commit string
		ok                 bool
	}{
		{"detached with newline", a + "\n", a, true},
		{"detached without newline", a, a, true},
		{"other commit", b + "\n", a, false},
		{"symbolic ref", "ref: refs/heads/main\n", a, false},
		{"short hash", a[:39] + "\n", a, false},
		{"two newlines", a + "\n\n", a, false},
		{"missing HEAD", "", a, false},
		{"oversized", strings.Repeat("a", maxHeadFile+1), a, false},
		{"uppercase pin", a + "\n", strings.ToUpper(a), false},
		{"short pin", a[:39] + "\n", a[:39], false},
		{"empty pin", "\n", "", false},
	} {
		err := CheckTreeHead(mk(c.head), c.commit)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
	// A missing HEAD is the open error itself, not a later symptom of it.
	if err := CheckTreeHead(t.TempDir(), a); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a directory with no .git: %v", err)
	}
	// A HEAD that cannot be read is a read error, not "tree is at ...".
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, ".git", "HEAD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := CheckTreeHead(d, a); err == nil || strings.Contains(err.Error(), "tree is at") || !strings.Contains(err.Error(), ".git/HEAD") {
		t.Errorf("an unreadable HEAD: %v", err)
	}
}
