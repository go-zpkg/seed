package seed

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// TarEntry is what a layer records about one path: everything a third party
// needs to compare a replayed build with a published one.
type TarEntry struct {
	Path   string
	Type   string // "dir", "file" or "symlink"
	Size   int64
	SHA256 string // of the content, files only
	Link   string // symlink target
	UID    int
	GID    int
	MTime  int64
	Mode   int64
}

// Listing is the entries of one tar, by path, and the sha256 of the whole
// stream (the layer's diffID when the stream is the layer).
type Listing struct {
	Entries map[string]TarEntry
	DiffID  string // "sha256:<hex>"
	Count   int
}

// maxListName bounds a path or link target in a listing (PATH_MAX on Linux);
// a variable so a test can lower it.
var maxListName = 4096

// ListTar reads a tar to its end and describes every entry. A duplicate path,
// an entry type other than dir, file or symlink, and more than maxPullFiles
// entries are refused: a listing is a verdict input, not a best effort.
func ListTar(r io.Reader) (*Listing, error) {
	h := sha256.New()
	tee := io.TeeReader(r, h)
	tr := tar.NewReader(tee)
	out := &Listing{Entries: map[string]TarEntry{}}
	var total int64
	for {
		hd, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		if out.Count >= maxTreeFiles {
			return nil, fmt.Errorf("tar: more than %d entries", maxTreeFiles)
		}
		out.Count++
		// The stream is not yet known to match its digest: bound what it can make
		// this process hash, hold or wait for. A sparse entry's Size is its real size.
		if len(hd.Name) > maxListName || len(hd.Linkname) > maxListName {
			return nil, fmt.Errorf("tar: an entry name or link target is longer than %d bytes", maxListName)
		}
		if hd.Size > maxTreeEntry {
			return nil, fmt.Errorf("tar %s: %d bytes exceeds the %d byte entry limit", hd.Name, hd.Size, maxTreeEntry)
		}
		if total += hd.Size; total > maxTreeTotal {
			return nil, fmt.Errorf("tar: more than %d bytes in total", maxTreeTotal)
		}
		e := TarEntry{
			Path: strings.TrimSuffix(hd.Name, "/"),
			Size: 0, UID: hd.Uid, GID: hd.Gid,
			MTime: hd.ModTime.Unix(), Mode: hd.Mode,
		}
		switch hd.Typeflag {
		case tar.TypeDir:
			e.Type = "dir"
		case tar.TypeSymlink:
			e.Type, e.Link = "symlink", hd.Linkname
		case tar.TypeReg:
			e.Type, e.Size = "file", hd.Size
			fh := sha256.New()
			if _, err := io.Copy(fh, tr); err != nil {
				return nil, fmt.Errorf("tar %s: %w", hd.Name, err)
			}
			e.SHA256 = hex.EncodeToString(fh.Sum(nil))
		default:
			return nil, fmt.Errorf("tar %s: entry type %q is not dir, file or symlink", hd.Name, hd.Typeflag)
		}
		if _, dup := out.Entries[e.Path]; dup {
			return nil, fmt.Errorf("tar: duplicate path %q", e.Path)
		}
		out.Entries[e.Path] = e
	}
	// The tar reader stops at its end marker; the digest covers what follows too.
	if err := drainLayer(tee); err != nil {
		return nil, err
	}
	out.DiffID = "sha256:" + hex.EncodeToString(h.Sum(nil))
	return out, nil
}

// Diff is one disagreement between two listings.
type Diff struct {
	Path   string
	Detail string
}

// Compare lists, per path, what differs between a (the published side) and b
// (the replay): a path on one side only, or a field that differs.
func Compare(a, b *Listing) []Diff {
	var ds []Diff
	paths := make([]string, 0, len(a.Entries)+len(b.Entries))
	for p := range a.Entries {
		paths = append(paths, p)
	}
	for p := range b.Entries {
		if _, ok := a.Entries[p]; !ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		x, okA := a.Entries[p]
		y, okB := b.Entries[p]
		switch {
		case !okB:
			ds = append(ds, Diff{p, "only in the published layer"})
		case !okA:
			ds = append(ds, Diff{p, "only in the replay"})
		default:
			var f []string
			add := func(name string, same bool, va, vb any) {
				if !same {
					f = append(f, fmt.Sprintf("%s %v != %v", name, va, vb))
				}
			}
			add("type", x.Type == y.Type, x.Type, y.Type)
			add("size", x.Size == y.Size, x.Size, y.Size)
			add("sha256", x.SHA256 == y.SHA256, x.SHA256, y.SHA256)
			add("link", x.Link == y.Link, x.Link, y.Link)
			add("uid", x.UID == y.UID, x.UID, y.UID)
			add("gid", x.GID == y.GID, x.GID, y.GID)
			add("mtime", x.MTime == y.MTime, x.MTime, y.MTime)
			add("mode", x.Mode == y.Mode, fmt.Sprintf("%04o", x.Mode), fmt.Sprintf("%04o", y.Mode))
			if len(f) > 0 {
				ds = append(ds, Diff{p, strings.Join(f, "; ")})
			}
		}
	}
	return ds
}
