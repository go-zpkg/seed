package seed

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Pack1 repackages the seed1 rootfs (one merged /usr tree, no per-package
// record of what installed what) into one <project>/v<version> tarball per
// project, the shape zpkb and zpkx install: every entry of a tarball lies under
// <project>/v<version>/, which is where the installer looks for it.
//
// Ownership is a TABLE (Pack1Rules), and the table is closed: a path no rule
// claims refuses the whole run, naming the paths. A split that dropped or
// guessed the owner of what it did not recognise would publish a seed that is
// not seed1, signed by the key that vouches for seed1.

// Pack1Rule says which files of the rootfs belong to one project. A path is
// matched on its form relative to /usr (the prefix the artifacts are relocated
// to), by the first rule, in table order, that has it.
type Pack1Rule struct {
	Project string // zpkg project, e.g. gnu.org/glibc
	Version string // the pinned upstream version
	// Prefixes are file or directory paths relative to /usr: a rule claims the
	// path itself and everything below it.
	Prefixes []string
	// Globs are path.Match patterns on the whole relative path, for what a
	// directory prefix cannot say (lib/libc.so.*).
	Globs []string
	// Drop marks a rule whose files are deliberately NOT repackaged (man and
	// info pages, translations, documentation: nothing builds from them). It
	// has no Project. Its paths are matched relative to /usr, or, outside /usr,
	// on the whole image path (etc/rpc). A dropped path is counted, never
	// silently lost: it is in the table, reviewed with it.
	Drop bool
}

// dropped says a Drop rule of the table owns rel. A Drop rule is consulted
// before the owning rules, so a documentation tree cannot be claimed by a
// project's broader prefix by accident.
func dropped(rules []Pack1Rule, rel string) bool {
	for _, r := range rules {
		if r.Drop && r.claims(rel) {
			return true
		}
	}
	return false
}

func (r Pack1Rule) claims(rel string) bool {
	for _, p := range r.Prefixes {
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
	}
	for _, g := range r.Globs {
		if ok, _ := path.Match(g, rel); ok {
			return true
		}
	}
	return false
}

// Pack1Report says what a run did, per "project@version".
type Pack1Report struct {
	Files    map[string]int
	Bytes    map[string]int64
	Dropped  int      // entries in no package: what a Drop rule owns, and the image layout (the / symlinks)
	Relocate []string // files whose content or symlink target was rewritten, as project:path
	// Unclaimed is every path no rule owns, set only when Pack1 returns
	// ErrUnclaimed (the error names them by directory).
	Unclaimed []string
}

// ErrUnclaimed is returned when a path of the image has no owner in the table.
var ErrUnclaimed = errors.New("paths of the image that no rule owns")

// Pack1 streams the rootfs layer r and writes <outDir>/<project>/v<version>.tar.gz
// for every rule that claimed something. It reads the layer once and never
// extracts it, so nothing depends on the filesystem's case rules (the kernel
// headers hold xt_CONNMARK.h and xt_connmark.h) or on a symlink being followed.
func Pack1(r io.Reader, rules []Pack1Rule, outDir string) (*Pack1Report, error) {
	return Pack1With(r, rules, dirCreator(outDir))
}

// PackCreator opens the output of one project: the tarball <project>/v<version>.tar.gz.
type PackCreator func(project, version string) (io.WriteCloser, error)

// dirCreator creates the tarballs under outDir, refusing to overwrite one.
func dirCreator(outDir string) PackCreator {
	return func(project, version string) (io.WriteCloser, error) {
		p := filepath.Join(outDir, filepath.FromSlash(project), "v"+version+".tar.gz")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	}
}

// readLinkerScript reads the bounded body of the linker script name, naming it
// in the error.
func readLinkerScript(r io.Reader, name string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxLinkerScript+1))
	if err != nil {
		return nil, fmt.Errorf("%q: %w", name, err)
	}
	return b, nil
}

// Pack1With is Pack1 over any destination. Every tar WriteHeader and Write
// error is checked where it happens: a header no format can encode (a mode
// outside the PAX range) and ErrWriteTooLong are returned but NOT sticky in
// archive/tar, so deferring them to Close would drop them silently.
func Pack1With(r io.Reader, rules []Pack1Rule, create PackCreator) (*Pack1Report, error) {
	rep := &Pack1Report{Files: map[string]int{}, Bytes: map[string]int64{}}
	type sink struct {
		w  io.WriteCloser
		gz *gzip.Writer
		tw *tar.Writer
	}
	sinks := map[string]*sink{}
	closeAll := func() error {
		var errs []error
		for _, s := range sinks {
			errs = append(errs, s.tw.Close(), s.gz.Close(), s.w.Close())
		}
		return errors.Join(errs...)
	}
	fail := func(err error) (*Pack1Report, error) { return nil, errors.Join(err, closeAll()) }
	open := func(rule Pack1Rule) (*sink, error) {
		key := rule.Project + "@" + rule.Version
		if s, ok := sinks[key]; ok {
			return s, nil
		}
		w, err := create(rule.Project, rule.Version)
		if err != nil {
			return nil, err
		}
		gz := gzip.NewWriter(w) // zero header: no name, no mtime, so the bytes are a function of the tree
		s := &sink{w: w, gz: gz, tw: tar.NewWriter(gz)}
		sinks[key] = s
		return s, nil
	}

	var (
		unclaimed []string
		total     int64
		entries   int
		nameBytes int
		links     = map[string]bool{}
		seen      = map[string]bool{}
		claimed   = map[int]bool{}
	)
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(fmt.Errorf("tar: %w", err))
		}
		entries++
		if entries > maxTreeFiles {
			return fail(fmt.Errorf("the layer has more than %d entries", maxTreeFiles))
		}
		name := strings.TrimSuffix(strings.TrimPrefix(path.Clean(h.Name), "./"), "/")
		// Bounds hold for every entry of every type, dropped or not, and before
		// any entry is skipped: they keep a layer whose digest is not yet
		// checked from costing unbounded work (tar discards a body it skips).
		nameBytes += len(h.Name)
		if nameBytes > maxTreeNames {
			return fail(fmt.Errorf("the entry names of the layer exceed %d bytes", maxTreeNames))
		}
		// Names come from bytes whose digest is not yet checked: they are quoted
		// in every message (no newline or workflow command can ride in a log line)
		// and a path is never longer than PATH_MAX, which also bounds the work
		// the symlink-ancestor pass below does per entry.
		if len(h.Name) > maxPathBytes || len(h.Linkname) > maxPathBytes {
			return fail(fmt.Errorf("entry %d: a name or link target longer than %d bytes", entries, maxPathBytes))
		}
		if h.Size > maxTreeEntry {
			return fail(fmt.Errorf("%q: %d bytes exceeds the %d byte entry limit", name, h.Size, maxTreeEntry))
		}
		total += h.Size
		if total > maxTreeTotal {
			return fail(fmt.Errorf("%q: the layer exceeds the %d byte total limit", name, maxTreeTotal))
		}
		if name == "." || name == "" {
			continue
		}
		rel, inUsr := strings.CutPrefix(name, "usr/")
		if !inUsr {
			if layoutOnly(name, h) || dropped(rules, name) {
				rep.Dropped++
			} else {
				unclaimed = append(unclaimed, name)
			}
			continue
		}
		if h.Typeflag == tar.TypeDir {
			continue // a project's directories come from its files; an empty one is lost
		}
		if dropped(rules, rel) {
			rep.Dropped++
			continue
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeSymlink {
			return fail(fmt.Errorf("%q: entry type %q is not a file or a symlink", name, h.Typeflag))
		}
		if h.Mode&(c_ISUID|c_ISGID) != 0 {
			return fail(fmt.Errorf("%q: setuid/setgid mode %o is not repackaged", name, h.Mode))
		}
		moved := false
		if h.Typeflag == tar.TypeSymlink {
			// A symlink has no body: a declared size would be copied into the
			// signed header and make a reader that skips it land inside the
			// next entry's bytes.
			if h.Size != 0 {
				return fail(fmt.Errorf("%q: a symlink declares %d bytes of body", name, h.Size))
			}
			h.Linkname, moved = relativeLink(rel, h.Linkname)
			if err := checkLinkname(rel, h.Linkname); err != nil {
				return fail(fmt.Errorf("%q: %w", name, err))
			}
			links[rel] = true
		}
		if seen[rel] {
			return fail(fmt.Errorf("%q: appears twice in the layer", name))
		}
		seen[rel] = true
		owner := -1
		for i := range rules {
			if !rules[i].Drop && rules[i].claims(rel) {
				owner = i
				break
			}
		}
		if owner < 0 {
			unclaimed = append(unclaimed, name)
			continue
		}
		claimed[owner] = true
		if moved {
			rep.Relocate = append(rep.Relocate, rules[owner].Project+":"+rel)
		}
		s, err := open(rules[owner])
		if err != nil {
			return fail(err)
		}
		// The header is built from nothing, so only these fields of the layer
		// reach a pack that will be signed: no owner, no extended attribute (file
		// capabilities, SELinux labels), no device number, no other date.
		oh := tar.Header{
			Typeflag: h.Typeflag,
			Name:     rules[owner].Project + "/v" + rules[owner].Version + "/" + rel,
			Size:     h.Size,
			Mode:     h.Mode,
			ModTime:  h.ModTime,
			Format:   tar.FormatPAX,
		}
		if h.Typeflag == tar.TypeSymlink {
			oh.Linkname = h.Linkname
		}
		key := rules[owner].Project + "@" + rules[owner].Version
		if h.Typeflag == tar.TypeReg {
			// What is rewritten is buffered and bounded: the linker scripts glibc
			// installs (maxLinkerScript), pkg-config files and the first line of
			// a script (relocateText). Everything else is streamed, so a layer
			// whose digest is not yet checked cannot make this process hold a
			// file in memory, and no other file that merely mentions "GNU ld
			// script" is altered.
			if linkerScripts[rel] && h.Size <= maxLinkerScript {
				body, err := readLinkerScript(tr, name)
				if err != nil {
					return fail(err)
				}
				if rewritten, changed := RelocateLinkerScript(body); changed {
					body = rewritten
					rep.Relocate = append(rep.Relocate, rules[owner].Project+":"+rel)
				}
				oh.Size = int64(len(body))
				// A refused header is not sticky in archive/tar: writing the body
				// after one would report "write too long" and hide the reason.
				err = s.tw.WriteHeader(&oh)
				if err != nil {
					return fail(fmt.Errorf("%q: %w", name, err))
				}
				_, err = s.tw.Write(body)
				if err != nil {
					return fail(fmt.Errorf("%q: %w", name, err))
				}
			} else {
				body, size, changed, err := relocateText(rel, h.Mode, h.Size, tr)
				if err != nil {
					return fail(fmt.Errorf("%q: %w", name, err))
				}
				if changed {
					rep.Relocate = append(rep.Relocate, rules[owner].Project+":"+rel)
				}
				oh.Size = size
				if err := s.tw.WriteHeader(&oh); err != nil {
					return fail(fmt.Errorf("%q: %w", name, err))
				}
				if _, err := io.Copy(s.tw, body); err != nil {
					return fail(fmt.Errorf("%q: %w", name, err))
				}
			}
		} else if err := s.tw.WriteHeader(&oh); err != nil {
			return fail(fmt.Errorf("%q: %w", name, err))
		}
		rep.Files[key]++
		rep.Bytes[key] += oh.Size
	}
	if err := closeAll(); err != nil {
		return nil, err
	}
	// Nothing may sit below a symlink (an extractor would write through it) or
	// below a regular file (the pack could not be extracted).
	for rel := range seen {
		for d := path.Dir(rel); d != "."; d = path.Dir(d) {
			if links[d] {
				return nil, fmt.Errorf("%q: lies below the symlink %q", "usr/"+rel, "usr/"+d)
			}
			if seen[d] {
				return nil, fmt.Errorf("%q: lies below the regular file %q", "usr/"+rel, "usr/"+d)
			}
		}
	}
	if len(unclaimed) > 0 {
		sort.Strings(unclaimed)
		rep.Unclaimed = unclaimed
		return rep, fmt.Errorf("%w (%d): %s", ErrUnclaimed, len(unclaimed), summarise(unclaimed, 60))
	}
	// A rule of the table that owns nothing means the image is not the one the
	// table was written for (or the table is stale): refuse, never publish a
	// seed that silently lacks a package.
	var empty []string
	for i, rule := range rules {
		if !rule.Drop && !claimed[i] {
			empty = append(empty, rule.Project+"@"+rule.Version)
		}
	}
	if len(empty) > 0 {
		return nil, fmt.Errorf("rules that claim nothing in the layer: %s", strings.Join(empty, ", "))
	}
	sort.Strings(rep.Relocate)
	return rep, nil
}

// Mode bits of a tar header (c_ISUID, c_ISGID of the format).
const (
	c_ISUID = 0o4000
	c_ISGID = 0o2000
)

// relativeLink rewrites an absolute symlink target inside /usr (bzip2's
// Makefile names its links by the install prefix) as the relative one that
// still resolves once the tree is extracted under another prefix. Any other
// target is returned as it is, for checkLinkname to judge.
func relativeLink(rel, link string) (string, bool) {
	to, ok := strings.CutPrefix(link, "/usr/")
	if !ok || path.Clean(link) != link {
		return link, false
	}
	up, dir := "", path.Dir(rel)
	for dir != "." && !strings.HasPrefix(to, dir+"/") {
		up, dir = up+"../", path.Dir(dir)
	}
	return up + strings.TrimPrefix(to, dir+"/"), true
}

// checkLinkname refuses a symlink that leaves the /usr tree it is relocated
// with: an absolute target, or one whose ".." climbs out of /usr.
func checkLinkname(rel, link string) error {
	if link == "" {
		return errors.New("symlink with an empty target")
	}
	if strings.HasPrefix(link, "/") {
		return fmt.Errorf("absolute symlink target %q", link)
	}
	// ".." is exact only when it leads: after a name it may step through a
	// symlink, so "x/../.." is refused whatever it collapses to.
	parts := strings.Split(link, "/")
	for i, p := range parts {
		if p == ".." && i > 0 && parts[i-1] != ".." {
			return fmt.Errorf("symlink target %q has a \"..\" after a name", link)
		}
	}
	if j := path.Join(path.Dir(rel), link); j == ".." || strings.HasPrefix(j, "../") {
		return fmt.Errorf("symlink target %q leaves /usr", link)
	}
	return nil
}

// layoutOnly says an entry outside /usr is the image's merged-usr layout (bin,
// lib, lib64, sbin as symlinks into usr) or a directory: the image's, not a
// package's.
func layoutOnly(name string, h *tar.Header) bool {
	switch h.Typeflag {
	case tar.TypeDir:
		return true
	case tar.TypeSymlink:
		return !strings.Contains(name, "/") && (h.Linkname == "usr" || strings.HasPrefix(h.Linkname, "usr/"))
	}
	return false
}

// summarise names the unclaimed paths grouped by their first three components
// with a count, so a table gap is one line per directory, not one per file.
// The names come from a layer whose digest is not yet checked, and the message
// reaches a CI log: they are quoted.
func summarise(paths []string, limit int) string {
	counts := map[string]int{}
	for _, p := range paths {
		parts := strings.Split(p, "/")
		if len(parts) > 3 {
			parts = parts[:3]
		}
		counts[strings.Join(parts, "/")]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for i, k := range keys {
		if i == limit {
			out = append(out, fmt.Sprintf("... and %d more directories", len(keys)-limit))
			break
		}
		out = append(out, fmt.Sprintf("%q (%d)", k, counts[k]))
	}
	return strings.Join(out, "; ")
}

// maxLinkerScript bounds what is read as a candidate linker script: glibc's are
// a few hundred bytes, and a library is never one.
const maxLinkerScript = 4096

// linkerScripts are the files of glibc that are linker scripts, relative to
// /usr. No other file is treated as one.
var linkerScripts = map[string]bool{"lib/libc.so": true, "lib/libm.so": true, "lib/libm.a": true}

// RelocateLinkerScript rewrites a glibc linker script (libc.so, libm.so) so
// that it names its members by file name instead of by absolute path. An
// absolute /usr/lib/libc.so.6 is looked up by lld inside --sysroot, and by GNU
// ld outside it: in neither case where the artifact was installed. A bare name
// is searched in the -L directories, which include the one the script was found
// in. Anything that is not a text "GNU ld script" is returned unchanged.
func RelocateLinkerScript(b []byte) ([]byte, bool) {
	s := string(b)
	if len(b) > maxLinkerScript || !strings.Contains(s, "GNU ld script") || strings.ContainsRune(s, 0) {
		return b, false
	}
	changed := false
	inComment := false
	var out strings.Builder
	for _, line := range strings.SplitAfter(s, "\n") {
		toks := strings.Split(line, " ")
		for i, t := range toks {
			w := strings.TrimRight(t, "\n")
			switch {
			case strings.Contains(w, "/*"):
				inComment = true
			case inComment:
			case strings.HasPrefix(w, "/") && len(w) > 1:
				toks[i] = path.Base(w) + t[len(w):]
				changed = true
			}
			if strings.Contains(w, "*/") {
				inComment = false
			}
		}
		out.WriteString(strings.Join(toks, " "))
	}
	if !changed {
		return b, false
	}
	return []byte(out.String()), true
}
