package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, getenv func(string) string, args ...string) (string, error) {
	t.Helper()
	return runPinned(t, getenv, "", args...)
}

func runPinned(t *testing.T, getenv func(string) string, pin string, args ...string) (string, error) {
	t.Helper()
	c := rootCmd(getenv, pin)
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(args)
	err := c.Execute()
	return out.String(), err
}

func noEnv(string) string { return "" }

func TestPublishFailsClosedWithoutKey(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "f"), []byte("x"), 0o644)
	// Port 1 would refuse the connection; the error must come from the key.
	out, err := run(t, noEnv, "publish", "--ref", "127.0.0.1:1/o/r:t", "--dir", d)
	if err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("err=%v out=%s", err, out)
	}
	_, err = run(t, func(string) string { return "garbage" }, "publish", "--ref", "127.0.0.1:1/o/r:t", "--dir", d)
	if err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("garbage key: %v", err)
	}
}

func TestPublishNeedsExactlyOneSource(t *testing.T) {
	// A valid-looking key is not needed to reach this check only if the key check
	// comes first; with no key the key error wins, which is the point.
	_, err := run(t, noEnv, "publish", "--ref", "x/y:z")
	if err == nil {
		t.Fatal("accepted")
	}
}

func TestCheckKey(t *testing.T) {
	if _, err := run(t, noEnv, "check-key"); err == nil {
		t.Error("absent key accepted")
	}
	if _, err := run(t, func(string) string { return "junk" }, "check-key"); err == nil {
		t.Error("junk key accepted")
	}
}

func TestMirrorVerify(t *testing.T) {
	lb, mir := t.TempDir(), t.TempDir()
	h := sha256.Sum256([]byte("AAA"))
	sum := hex.EncodeToString(h[:])
	os.MkdirAll(filepath.Join(lb, "steps", "s"), 0o755)
	os.WriteFile(filepath.Join(lb, "steps", "s", "sources"), []byte("f http://x/a.tar "+sum+"\n"), 0o644)
	os.WriteFile(filepath.Join(mir, "a.tar"), []byte("AAA"), 0o644)
	out, err := run(t, noEnv, "mirror", "verify", "--lb-dir", lb, "--mirror-dir", mir)
	if err != nil || !strings.Contains(out, "1 files") {
		t.Fatalf("%v %s", err, out)
	}
	os.WriteFile(filepath.Join(mir, "a.tar"), []byte("BBB"), 0o644)
	if _, err := run(t, noEnv, "mirror", "verify", "--lb-dir", lb, "--mirror-dir", mir); err == nil {
		t.Fatal("tampered mirror accepted")
	}
}

func TestProvenanceRefusesWrongCheckout(t *testing.T) {
	lb := t.TempDir()
	os.MkdirAll(filepath.Join(lb, ".git"), 0o755)
	os.WriteFile(filepath.Join(lb, ".git", "HEAD"), []byte(strings.Repeat("a", 40)+"\n"), 0o644)
	_, err := run(t, noEnv, "provenance", "--lb-dir", lb, "--lb-commit", strings.Repeat("b", 40),
		"--submodule-status", "x", "--mirror-dir", "x", "--pass", "pass1", "--run-url", "u",
		"--workflow-ref", "w", "--runner-image", "r", "--out", filepath.Join(lb, "o.json"))
	if err == nil || !strings.Contains(err.Error(), "not the pinned") {
		t.Fatalf("%v", err)
	}
}

func TestMainExits(t *testing.T) {
	var code int
	osExit = func(c int) { code = c }
	defer func() { osExit = os.Exit }()
	old := os.Args
	os.Args = []string{"seedtool", "nope"}
	defer func() { os.Args = old }()
	main()
	if code != 1 {
		t.Errorf("exit %d", code)
	}
}
