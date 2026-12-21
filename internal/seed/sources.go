// Package seed holds the logic of the go-zpkg gen0 seed pipeline: reading
// live-bootstrap's source lists, verifying a distfile mirror against them,
// describing the inputs of a build, and publishing a signed result.
package seed

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Entry is one line of a live-bootstrap steps/*/sources file, reduced to what
// the mirror holds: a file Name whose SHA-256 is Checksum.
//
// The grammar is the one mirror.sh reads (word-split, POSIX sh):
//
//	f|file <uri> <sha256> [filename]
//	g|git  <repo>~<ref> <http-source> <sha256> [tarball]
type Entry struct {
	Kind     string // "file" or "git"
	URI      string
	Checksum string
	Name     string
}

// maxLine bounds one line of a sources file; the longest real one is a few
// hundred bytes.
const maxLine = 4096

// ParseLine parses one sources line. An empty line yields (Entry{}, false,
// nil): mirror.sh word-splits it into nothing and does nothing.
func ParseLine(line string) (Entry, bool, error) {
	if len(line) > maxLine {
		return Entry{}, false, fmt.Errorf("sources line longer than %d bytes", maxLine)
	}
	f := strings.Fields(line)
	if len(f) == 0 {
		return Entry{}, false, nil
	}
	var e Entry
	switch f[0] {
	case "f", "file":
		if len(f) < 3 || len(f) > 4 {
			return Entry{}, false, fmt.Errorf("file line wants 3 or 4 fields, has %d", len(f))
		}
		e = Entry{Kind: "file", URI: f[1], Checksum: f[2]}
		if len(f) == 4 {
			e.Name = f[3]
		} else {
			e.Name = path.Base(f[1])
		}
	case "g", "git":
		if len(f) < 4 || len(f) > 5 {
			return Entry{}, false, fmt.Errorf("git line wants 4 or 5 fields, has %d", len(f))
		}
		e = Entry{Kind: "git", URI: f[1], Checksum: f[3]}
		if len(f) == 5 {
			e.Name = f[4]
		} else {
			e.Name = path.Base(f[2])
		}
		if e.Name == "_" {
			return Entry{}, false, errors.New("git line has no tarball name and no http source")
		}
	default:
		return Entry{}, false, fmt.Errorf("unknown source type %q", f[0])
	}
	if err := validChecksum(e.Checksum); err != nil {
		return Entry{}, false, err
	}
	if err := validName(e.Name); err != nil {
		return Entry{}, false, err
	}
	return e, true, nil
}

func validChecksum(s string) error {
	if len(s) != sha256.Size*2 {
		return fmt.Errorf("checksum %q is not 64 hex digits", s)
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return fmt.Errorf("checksum %q is not lower-case hex", s)
		}
	}
	return nil
}

// validName refuses a name that is not one plain file in the mirror
// directory: the name comes from a file we read, and becomes a path.
func validName(n string) error {
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\\x00") || strings.HasPrefix(n, "-") {
		return fmt.Errorf("file name %q is not a plain name", n)
	}
	return nil
}

// ParseSources parses a whole sources file.
func ParseSources(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLine+2)
	for n := 1; sc.Scan(); n++ {
		e, ok, err := ParseLine(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if ok {
			out = append(out, e)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ReadSteps reads every steps/*/sources under a live-bootstrap checkout and
// returns the entries keyed by mirror file name. Two entries naming one file
// with different checksums are a conflict, not a choice.
func ReadSteps(lbDir string) (map[string]Entry, error) {
	files, err := filepath.Glob(filepath.Join(lbDir, "steps", "*", "sources"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no steps/*/sources under %s: not a live-bootstrap checkout", lbDir)
	}
	sort.Strings(files)
	all := map[string]Entry{}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		es, err := ParseSources(fh)
		fh.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		for _, e := range es {
			if old, ok := all[e.Name]; ok && old.Checksum != e.Checksum {
				return nil, fmt.Errorf("%s: %s has checksum %s here and %s elsewhere", f, e.Name, e.Checksum, old.Checksum)
			}
			all[e.Name] = e
		}
	}
	return all, nil
}

// FileSum is one mirror file as measured.
type FileSum struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Mirror is the measured content of a distfile mirror directory.
type Mirror struct {
	Files []FileSum `json:"files"`
	// Digest is the SHA-256 of the sorted "<sha256>  <name>\n" listing, which
	// is what `LC_ALL=C sha256sum * | sha256sum` prints inside the directory.
	Digest string `json:"digest"`
}

// MeasureMirror hashes every file of dir (flat: a directory or a symlink in
// it is refused) and computes the listing digest.
func MeasureMirror(dir string) (*Mirror, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := &Mirror{}
	for _, de := range ents {
		if !de.Type().IsRegular() {
			return nil, fmt.Errorf("%s: not a regular file (mode %v)", de.Name(), de.Type())
		}
		sum, size, err := hashFile(filepath.Join(dir, de.Name()))
		if err != nil {
			return nil, err
		}
		m.Files = append(m.Files, FileSum{Name: de.Name(), SHA256: sum, Size: size})
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Name < m.Files[j].Name })
	h := sha256.New()
	for _, f := range m.Files {
		fmt.Fprintf(h, "%s  %s\n", f.SHA256, f.Name)
	}
	m.Digest = hex.EncodeToString(h.Sum(nil))
	return m, nil
}

// hashFile returns the SHA-256 and the size of the file, measured in one read.
func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// VerifyMirror checks the measured mirror against the declared sources, both
// ways: every declared file present with its declared checksum, and no file
// present that nothing declares (the mirror digest must cover exactly the
// inputs). All problems are returned together.
func VerifyMirror(m *Mirror, want map[string]Entry) error {
	if m == nil {
		return errors.New("no mirror measurement to verify")
	}
	have := map[string]FileSum{}
	for _, f := range m.Files {
		have[f.Name] = f
	}
	var bad []string
	for name, e := range want {
		f, ok := have[name]
		switch {
		case !ok:
			bad = append(bad, "missing: "+name)
		case f.SHA256 != e.Checksum:
			bad = append(bad, fmt.Sprintf("checksum mismatch: %s has %s, sources say %s", name, f.SHA256, e.Checksum))
		}
	}
	for name := range have {
		if _, ok := want[name]; !ok {
			bad = append(bad, "undeclared: "+name)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("mirror does not match steps/*/sources (%d problems):\n  %s", len(bad), strings.Join(bad, "\n  "))
}
