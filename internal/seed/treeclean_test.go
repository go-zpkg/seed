package seed

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// git runs git in dir with a fixed identity and file transport enabled, so the
// tests build a real worktree with a real submodule.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{
		"-c", "user.name=t", "-c", "user.email=t@example.invalid",
		"-c", "protocol.file.allow=always", "-c", "commit.gpgsign=false",
	}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func putFile(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newTreeWithSubmodule returns a committed worktree holding one submodule.
func newTreeWithSubmodule(t *testing.T) (tree, sub string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	subSrc := filepath.Join(root, "subsrc")
	tree = filepath.Join(root, "tree")
	for _, d := range []string{subSrc, tree} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		gitIn(t, d, "init", "-q", "-b", "main")
	}
	putFile(t, filepath.Join(subSrc, "s.txt"), "s\n")
	gitIn(t, subSrc, "add", ".")
	gitIn(t, subSrc, "commit", "-q", "-m", "s")
	putFile(t, filepath.Join(tree, "a.txt"), "a\n")
	gitIn(t, tree, "add", ".")
	gitIn(t, tree, "submodule", "add", "-q", subSrc, "sub")
	gitIn(t, tree, "commit", "-q", "-m", "t")
	return tree, filepath.Join(tree, "sub")
}

func TestCheckTreeClean(t *testing.T) {
	tree, sub := newTreeWithSubmodule(t)
	if err := CheckTreeClean(tree); err != nil {
		t.Fatalf("clean tree refused: %v", err)
	}
	head := gitIn(t, tree, "rev-parse", "HEAD")
	// actions/checkout at a commit leaves HEAD detached, which is what
	// CheckTreeHead requires.
	gitIn(t, tree, "checkout", "-q", "--detach", head)
	if err := CheckTreeHead(tree, head); err != nil {
		t.Fatalf("real worktree HEAD refused: %v", err)
	}

	cases := []struct {
		name string
		edit func()
		undo func()
	}{
		{"modified file",
			func() { putFile(t, filepath.Join(tree, "a.txt"), "changed\n") },
			func() { putFile(t, filepath.Join(tree, "a.txt"), "a\n") }},
		{"untracked file",
			func() { putFile(t, filepath.Join(tree, "new.txt"), "x\n") },
			func() { _ = os.Remove(filepath.Join(tree, "new.txt")) }},
		{"modified file in submodule",
			func() { putFile(t, filepath.Join(sub, "s.txt"), "changed\n") },
			func() { putFile(t, filepath.Join(sub, "s.txt"), "s\n") }},
		{"untracked file in submodule",
			func() { putFile(t, filepath.Join(sub, "new.txt"), "x\n") },
			func() { _ = os.Remove(filepath.Join(sub, "new.txt")) }},
		{"submodule at another commit",
			func() {
				putFile(t, filepath.Join(sub, "n.txt"), "n\n")
				gitIn(t, sub, "add", ".")
				gitIn(t, sub, "commit", "-q", "-m", "n")
			},
			func() { gitIn(t, sub, "reset", "-q", "--hard", "HEAD~1") }},
	}
	for _, c := range cases {
		c.edit()
		if err := CheckTreeClean(tree); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
		c.undo()
		if err := CheckTreeClean(tree); err != nil {
			t.Fatalf("%s: undo left the tree dirty: %v", c.name, err)
		}
	}
}

func TestCheckTreeCleanNotARepository(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	if err := CheckTreeClean(t.TempDir()); err == nil {
		t.Fatal("a directory that is not a repository was accepted")
	}
}

func TestCheckTreeCleanUninitialisedSubmodule(t *testing.T) {
	tree, _ := newTreeWithSubmodule(t)
	gitIn(t, tree, "submodule", "deinit", "-q", "-f", "sub")
	if err := CheckTreeClean(tree); err == nil {
		t.Fatal("a submodule that is not checked out was accepted")
	}
}
