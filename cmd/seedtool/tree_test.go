package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/registry"
)

func TestImagePullAbsentOK(t *testing.T) {
	kp, _ := sign.Generate()
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	ref := strings.TrimPrefix(srv.URL, "http://") + "/go-zpkg/seed0-lb:lb-" + strings.Repeat("a", 40)
	d := t.TempDir()
	dir, status := filepath.Join(d, "lb"), filepath.Join(d, "out")
	os.WriteFile(status, []byte("other=1\n"), 0o644) // GITHUB_OUTPUT is appended to

	// Without --absent-ok an absent tag is an error and nothing is written.
	if _, err := runPinned(t, noEnv, kp.PublicKeyString(), "image", "pull", "--ref", ref, "--dir", dir, "--status-out", status); err == nil {
		t.Fatal("an absent tag was accepted without --absent-ok")
	}
	if b, _ := os.ReadFile(status); string(b) != "other=1\n" {
		t.Errorf("status written on a failure: %q", b)
	}
	out, err := runPinned(t, noEnv, kp.PublicKeyString(), "image", "pull", "--ref", ref, "--dir", dir, "--absent-ok", "--status-out", status)
	if err != nil || !strings.Contains(out, "absent ") {
		t.Fatalf("%v %q", err, out)
	}
	if b, _ := os.ReadFile(status); string(b) != "other=1\nimage=absent\n" {
		t.Errorf("status %q", b)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("directory created")
	}
	// Without --status-out it still succeeds.
	if _, err := runPinned(t, noEnv, kp.PublicKeyString(), "image", "pull", "--ref", ref, "--dir", dir, "--absent-ok"); err != nil {
		t.Error(err)
	}
}

func TestImagePullAbsentOKStillFailsClosed(t *testing.T) {
	p := publishTree(t)
	d := t.TempDir()
	status := filepath.Join(d, "out")

	// A present tag reports pulled.
	if _, err := runPinned(t, noEnv, p.pin, "image", "pull", "--ref", p.ref, "--dir", filepath.Join(d, "ok"), "--absent-ok", "--status-out", status); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(status); string(b) != "image=pulled\n" {
		t.Errorf("status %q", b)
	}
	// A wrong digest, another key and an unreachable registry stay errors.
	wrong := "sha256:" + strings.Repeat("0", 64)
	if _, err := runPinned(t, noEnv, p.pin, "image", "pull", "--ref", p.ref, "--dir", filepath.Join(d, "w"), "--absent-ok", "--expect-digest", wrong); err == nil {
		t.Error("a wrong digest was accepted with --absent-ok")
	}
	other, _ := sign.Generate()
	if _, err := runPinned(t, noEnv, other.PublicKeyString(), "image", "pull", "--ref", p.ref, "--dir", filepath.Join(d, "k"), "--absent-ok"); err == nil {
		t.Error("another key was accepted with --absent-ok")
	}
	dead := httptest.NewServer(registry.New())
	host := strings.TrimPrefix(dead.URL, "http://")
	dead.Close()
	if _, err := runPinned(t, noEnv, p.pin, "image", "pull", "--ref", host+"/o/r:t", "--dir", filepath.Join(d, "u"), "--absent-ok"); err == nil {
		t.Error("an unreachable registry was reported as absent")
	}
}

func TestTreeCheck(t *testing.T) {
	commit := strings.Repeat("b", 40)
	lb := t.TempDir()
	if err := os.MkdirAll(filepath.Join(lb, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lb, ".git", "HEAD"), []byte(commit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := runPinned(t, noEnv, "", "tree", "check", "--lb-dir", lb, "--lb-commit", commit)
	if err != nil || !strings.Contains(out, "tree at "+commit) {
		t.Fatalf("%v %q", err, out)
	}
	if _, err := runPinned(t, noEnv, "", "tree", "check", "--lb-dir", lb, "--lb-commit", strings.Repeat("c", 40)); err == nil {
		t.Error("another commit was accepted")
	}
	// A .git/HEAD alone is not a repository: --clean must refuse it.
	if _, err := runPinned(t, noEnv, "", "tree", "check", "--clean", "--lb-dir", lb, "--lb-commit", commit); err == nil {
		t.Error("--clean accepted a directory that is not a git worktree")
	}
}
