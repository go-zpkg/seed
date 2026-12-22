package seed

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// maxHeadFile bounds what CheckTreeHead reads from .git/HEAD (a detached HEAD is
// 41 bytes; a symbolic ref is a short path).
const maxHeadFile = 4096

// CheckTreeHead refuses a live-bootstrap tree whose checked-out commit is not
// commit. It reads .git/HEAD, which must hold exactly the 40-hex commit
// (detached, as actions/checkout leaves a ref pinned by hash): a symbolic ref, a
// short hash or a different commit is refused, so a tree published or pulled
// under the tag lb-<commit> is the tree of that commit and no other.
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
