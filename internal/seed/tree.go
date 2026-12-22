package seed

import (
	"fmt"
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
	buf := make([]byte, maxHeadFile+1)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return fmt.Errorf(".git/HEAD: %w", err)
	}
	if n > maxHeadFile {
		return fmt.Errorf(".git/HEAD is larger than %d bytes", maxHeadFile)
	}
	head := strings.TrimSuffix(string(buf[:n]), "\n")
	if head != commit {
		return fmt.Errorf("tree is at %q, not at %s", head, commit)
	}
	return nil
}
