package seed

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Bounds on a pulled rootfs (the seed target is ~3.3 GB and some 10^5 files
// after the last pass); variables only so a test can lower them.
var (
	maxTreeEntry int64 = 8 << 30
	maxTreeTotal int64 = 32 << 30
	maxTreeFiles       = 4 << 20
	// the sum of the entry names pack1 holds before the layer digest is checked
	maxTreeNames = 64 << 20
	// the longest entry name or link target pack1 reads (PATH_MAX)
	maxPathBytes = 4096
)

// The operations on the extracted tree whose failure cannot be provoked on a
// healthy filesystem; variables only so a test can make them fail.
var (
	chmodFn  = os.Chmod
	chtimeFn = os.Chtimes
	createFn = func(name string) (io.WriteCloser, error) {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
)

// PublishedLayer is the verified single layer of a published seed image.
type PublishedLayer struct {
	Repo   string // registry/repo, without the tag
	Digest string // sha256:<hex> of the image manifest, whose signature was verified
	R      io.ReadCloser
}

// OpenPublished resolves ref (which must carry a tag), requires its manifest
// digest to equal expect when expect is not empty, verifies the cosign-style
// signature under pin and returns the layer stream. The layer's own digest is
// checked when the stream is read to its end: read it all (Drain does).
func OpenPublished(ref, pin, expect string, opts []remote.Option) (*PublishedLayer, error) {
	tag, pub, err := parseTrusted(ref, pin)
	if err != nil {
		return nil, err
	}
	l, err := openLayer(tag, pub, expect, opts)
	if err != nil {
		return nil, err
	}
	return &PublishedLayer{Repo: l.repo.Name(), Digest: l.dg.String(), R: l.rc}, nil
}

// Drain reads what is left of the layer after its tar ended, so that the layer
// digest is checked, within the trailer bound.
func (p *PublishedLayer) Drain() error { return drainLayer(p.R) }

// Close releases the stream.
func (p *PublishedLayer) Close() error { return p.R.Close() }

// PullImage extracts the whole rootfs published under ref into dir (absent or
// empty), as pass2 and pass3 need the previous pass's target. It verifies the
// signature under pin, requires the tag to resolve to expect when that is not
// empty, and removes what it wrote on any failure.
func PullImage(ref, pin, expect, dir string, opts []remote.Option) (PulledMirror, error) {
	if err := checkEmptyDir(dir); err != nil {
		return PulledMirror{}, err
	}
	p, err := OpenPublished(ref, pin, expect, opts)
	if err != nil {
		return PulledMirror{}, err
	}
	defer p.Close()
	_, statErr := os.Stat(dir)
	created := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return PulledMirror{}, err
	}
	err = ExtractTree(p.R, dir)
	if err == nil {
		err = p.Drain()
	}
	if err != nil {
		err = errors.Join(err, discard(dir, created))
		return PulledMirror{}, fmt.Errorf("%s@%s: %w", p.Repo, p.Digest, err)
	}
	return PulledMirror{Repo: p.Repo, Digest: p.Digest}, nil
}

// ExtractTree unpacks a seed layer into dir, which must exist and be empty. It
// accepts only directories, regular files and symlinks, creates a path only
// under a directory it created itself (so no symlink is ever followed), and
// bounds entry size, total size and entry count. Modes, including setuid, setgid
// and sticky, and mtimes are restored; uid and gid are not (the caller is not
// root, and the layer records 0:0).
func ExtractTree(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	dirs := map[string]*tar.Header{} // created directories, for the final chmod/chtimes
	seen := map[string]bool{}
	var total int64
	var n int
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		if n++; n > maxTreeFiles {
			return fmt.Errorf("tar: more than %d entries", maxTreeFiles)
		}
		rel := strings.TrimSuffix(h.Name, "/")
		if rel == "" || rel != path.Clean(rel) || path.IsAbs(rel) || rel == ".." ||
			strings.HasPrefix(rel, "../") || strings.ContainsRune(rel, 0) || strings.ContainsRune(rel, '\\') {
			return fmt.Errorf("tar entry %q: unsafe name", h.Name)
		}
		if seen[rel] {
			return fmt.Errorf("tar entry %q: duplicate", h.Name)
		}
		seen[rel] = true
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if parent := path.Dir(rel); parent != "." {
			if dirs[parent] == nil {
				return fmt.Errorf("tar entry %q: parent directory not listed before it", h.Name)
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.Mkdir(full, 0o700); err != nil {
				return err
			}
			dirs[rel] = h
		case tar.TypeSymlink:
			// A NUL in the target cannot reach here: archive/tar's
			// parsePAXRecord refuses one, and a ustar field ends at it.
			if err := os.Symlink(h.Linkname, full); err != nil {
				return err
			}
		case tar.TypeReg:
			if h.Size < 0 || h.Size > maxTreeEntry {
				return fmt.Errorf("tar entry %q: %d bytes exceeds the %d bound", h.Name, h.Size, maxTreeEntry)
			}
			if total += h.Size; total > maxTreeTotal {
				return fmt.Errorf("tar: more than %d bytes in total", maxTreeTotal)
			}
			if err := writeFile(full, tr, h); err != nil {
				return err
			}
		default:
			return fmt.Errorf("tar entry %q: type %q is not dir, file or symlink", h.Name, h.Typeflag)
		}
	}
	// Deepest first, so a directory made read-only does not block its children.
	names := make([]string, 0, len(dirs))
	for n := range dirs {
		names = append(names, n)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, n := range names {
		h := dirs[n]
		full := filepath.Join(dir, filepath.FromSlash(n))
		if err := chmodFn(full, fileMode(h.Mode)); err != nil {
			return err
		}
		if err := chtimeFn(full, time.Time{}, h.ModTime); err != nil {
			return err
		}
	}
	return nil
}

func writeFile(full string, r io.Reader, h *tar.Header) error {
	f, err := createFn(full)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(f, r, h.Size); err != nil {
		f.Close()
		return fmt.Errorf("tar entry %q: %w", h.Name, err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := chmodFn(full, fileMode(h.Mode)); err != nil {
		return err
	}
	return chtimeFn(full, time.Time{}, h.ModTime)
}

// fileMode maps tar mode bits to a Go file mode, setuid, setgid and sticky included.
func fileMode(m int64) fs.FileMode {
	fm := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		fm |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		fm |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		fm |= fs.ModeSticky
	}
	return fm
}
