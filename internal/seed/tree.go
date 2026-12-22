package seed

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// maxHeadFile bounds what CheckTreeHead reads from .git/HEAD (a detached HEAD is
// 41 bytes; a symbolic ref is a short path).
const maxHeadFile = 4096

// CheckTreeClean refuses a working tree that differs from what its HEAD and its
// submodules record: any modified, deleted or untracked file (submodules
// included, ignore rules honoured), and any submodule not at its recorded
// commit. CheckTreeHead alone proves only which commit HEAD names; this is what
// makes the published tree "the tree of that commit".
func CheckTreeClean(dir string) error {
	status, sub, err := gitTreeState(dir)
	if err != nil {
		return err
	}
	if len(status) != 0 {
		return fmt.Errorf("tree has changes against its commit:\n%s", status)
	}
	_, err = ParseSubmoduleStatus(bytes.NewReader(sub))
	return err
}

// gitTreeState returns `git status --porcelain` and `git submodule status
// --recursive` of dir; a git that fails is an error, never an empty answer.
func gitTreeState(dir string) (status, sub []byte, err error) {
	for i, args := range [][]string{
		{"status", "--porcelain", "--ignore-submodules=none"},
		{"submodule", "status", "--recursive"},
	} {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
		if err != nil {
			return nil, nil, fmt.Errorf("git %s: %w", args[0], err)
		}
		if i == 0 {
			status = out
		} else {
			sub = out
		}
	}
	return status, sub, nil
}

// CheckTreeHead refuses a live-bootstrap tree whose checked-out commit is not
// commit. It reads .git/HEAD, which must hold exactly the 40-hex commit
// (detached, as actions/checkout leaves a ref pinned by hash): a symbolic ref, a
// short hash or a different commit is refused. It proves only which commit HEAD
// names; pair it with CheckTreeClean to show the files are that commit's.
func CheckTreeHead(dir, commit string) error {
	if !isHex40(commit) {
		return fmt.Errorf("commit %q is not 40 lowercase hex digits", commit)
	}
	f, err := os.Open(filepath.Join(dir, ".git", "HEAD"))
	if err != nil {
		return err
	}
	defer f.Close()
	// At most maxHeadFile bytes are read; a longer file cannot equal a 40-hex
	// commit, so the comparison below refuses it.
	buf, err := io.ReadAll(io.LimitReader(f, maxHeadFile))
	if err != nil {
		return fmt.Errorf(".git/HEAD: %w", err)
	}
	head := strings.TrimSuffix(string(buf), "\n")
	if head != commit {
		return fmt.Errorf("tree is at %q, not at %s", head, commit)
	}
	return nil
}
