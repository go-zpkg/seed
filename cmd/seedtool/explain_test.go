package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-zpkg/seed/internal/seed"
)

func TestExplainDiffCmd(t *testing.T) {
	mk := func(name, body string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("same\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := seed.TarDir(f, dir); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b, c := mk("a.tar", "one\n"), mk("b.tar", "one\n"), mk("c.tar", "two\n")

	out, err := run(t, noEnv, "image", "explain-diff", "--layer-tar", a, "--tar", b)
	if err != nil || !strings.Contains(out, "0 entries differ") || !strings.Contains(out, "verdict: EXPLAINED") {
		t.Errorf("identical trees: %v\n%s", err, out)
	}

	// A plain file that differs holds no old prefix: nothing explains it.
	out, err = run(t, noEnv, "image", "explain-diff", "--layer-tar", a, "--tar", c)
	if err == nil || !strings.Contains(out, "UNEXPLAINED b.txt") || !strings.Contains(out, "verdict: UNEXPLAINED") {
		t.Errorf("different trees: %v\n%s", err, out)
	}

	for _, args := range [][]string{
		{"image", "explain-diff", "--tar", b},
		{"image", "explain-diff", "--layer-tar", a},
		{"image", "explain-diff", "--layer-tar", a, "--ref", "x/y:z", "--tar", b},
		{"image", "explain-diff", "--layer-tar", a, "--tar", b, "--dir", t.TempDir()},
	} {
		if _, err := run(t, noEnv, args...); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
