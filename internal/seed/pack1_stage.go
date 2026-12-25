package seed

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// listDir is os.ReadDir; a variable only so a test can make the listing of
// --out fail on a runner where file permissions do not bind (root).
var listDir = os.ReadDir

// Pack1Staged is Pack1 that leaves nothing in outDir unless the whole run was
// accepted. The tarballs are written under a staging directory inside outDir,
// finish runs after the split (the layer digest is only known at the end of the
// stream, so the caller verifies it there), and only when both succeed are the
// tarballs moved into place. On any error the staging directory is removed:
// a refused run must not leave tarballs that look signable.
func Pack1Staged(r io.Reader, rules []Pack1Rule, outDir string, finish func() error) (*Pack1Report, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	// publish-packs signs every pack it finds under the directory: a pack that
	// was already there would be signed as if this run had produced it.
	if left, err := listDir(outDir); err != nil {
		return nil, err
	} else if len(left) > 0 {
		return nil, fmt.Errorf("%s is not empty (%d entries): refusing to mix this run with what is there", outDir, len(left))
	}
	stage, err := os.MkdirTemp(outDir, ".pack1-")
	if err != nil {
		return nil, err
	}
	rep, err := Pack1With(r, rules, dirCreator(stage))
	if err == nil && finish != nil {
		err = finish()
	}
	if err != nil {
		return rep, errors.Join(err, os.RemoveAll(stage))
	}
	if err := promote(stage, outDir); err != nil {
		return nil, errors.Join(err, os.RemoveAll(stage))
	}
	return rep, os.RemoveAll(stage)
}

// promote moves every regular file under stage to the same relative path under
// outDir, refusing to replace anything already there.
func promote(stage, outDir string) error {
	var moved []string
	err := filepath.WalkDir(stage, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		// WalkDir only yields paths under stage, so the prefix is always there.
		dst := filepath.Join(outDir, strings.TrimPrefix(p, stage+string(filepath.Separator)))
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("%s already exists, not overwriting it", dst)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.Rename(p, dst); err != nil {
			return err
		}
		moved = append(moved, dst)
		return nil
	})
	if err != nil {
		for _, m := range moved {
			err = errors.Join(err, os.Remove(m))
		}
	}
	return err
}
