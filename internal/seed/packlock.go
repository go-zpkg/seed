package seed

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// PackLockVersion is the format version of seed.lock.
const PackLockVersion = 1

// PackLock is the seed.lock a consumer commits: the registry that serves the
// seed artifacts, the key that signs them and the digest of each one. A
// consumer trusts the digests and the key, never the registry, so a mirror
// serving the same bytes is accepted and any other bytes are refused.
//
// Digest is the sha256 of the artifact tarball, which is the digest of the
// artifact's single layer as the registry reports it.
type PackLock struct {
	Version   int            `json:"version"`
	Registry  string         `json:"registry"`
	Key       string         `json:"key"`
	Source    string         `json:"source"`
	Artifacts []PackLockItem `json:"artifacts"`
}

// PackLockItem is one seed artifact. Requires lists the projects of the same lock
// it needs to run. It is the whole graph for a consumer, so it is written even
// when it is empty: a missing list would read as "needs nothing".
type PackLockItem struct {
	Project  string   `json:"project"`
	Version  string   `json:"version"`
	Platform string   `json:"platform"`
	Digest   string   `json:"digest"`
	Requires []string `json:"requires"`
}

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// sourceRE is repo@digest in printable ASCII: the source is written into each
// recipe file line by line, so a space or a newline would add lines to it.
var sourceRE = regexp.MustCompile(`^[!-?A-~]+@sha256:[0-9a-f]{64}$`)

// itemRE is what a project, a version or a platform may be: a consumer builds
// registry paths and file paths from them, so no space, no control character, no
// empty element and none that starts with a dot.
var itemRE = regexp.MustCompile(`^[0-9A-Za-z_][0-9A-Za-z._+~-]*(/[0-9A-Za-z_][0-9A-Za-z._+~-]*)*$`)

// relPath, marshalIndent and openPack are filepath.Rel, json.MarshalIndent and
// os.Open; variables only so a test can make them, or a read, fail, which the
// arguments used here cannot.
var (
	relPath       = filepath.Rel
	marshalIndent = json.MarshalIndent
	openPack      = func(p string) (io.ReadCloser, error) { return os.Open(p) }
)

// Validate refuses a lock that a consumer could not use unambiguously.
func (l *PackLock) Validate() error {
	if l.Version != PackLockVersion {
		return fmt.Errorf("seed.lock version %d, want %d", l.Version, PackLockVersion)
	}
	if !strings.HasPrefix(l.Registry, "oci://") || len(l.Registry) == len("oci://") {
		return fmt.Errorf("seed.lock registry %q is not an oci:// location", l.Registry)
	}
	if l.Key == "" {
		return errors.New("seed.lock names no public key")
	}
	if !sourceRE.MatchString(l.Source) {
		return fmt.Errorf("seed.lock source %q is not repo@sha256:<64 hex>", l.Source)
	}
	if len(l.Artifacts) == 0 {
		return errors.New("seed.lock lists no artifact")
	}
	seen := map[string]bool{}
	for _, a := range l.Artifacts {
		if a.Project == "" || a.Version == "" || a.Platform == "" {
			return fmt.Errorf("seed.lock entry %+v is incomplete", a)
		}
		if !itemRE.MatchString(a.Project) || !itemRE.MatchString(a.Version) || !itemRE.MatchString(a.Platform) {
			return fmt.Errorf("seed.lock entry %q %q %q: a name holds more than letters, digits and . _ + ~ - between slashes", a.Project, a.Version, a.Platform)
		}
		if !digestRE.MatchString(a.Digest) {
			return fmt.Errorf("seed.lock entry %s %s: digest %q is not sha256:<64 hex>", a.Project, a.Version, a.Digest)
		}
		k := a.Project + "\x00" + a.Version + "\x00" + a.Platform
		if seen[k] {
			return fmt.Errorf("seed.lock lists %s %s %s twice", a.Project, a.Version, a.Platform)
		}
		seen[k] = true
	}
	return l.checkRequires()
}

// checkRequires refuses a requires that does not name, for each entry, one listed
// package per project. A cycle is accepted: gcc and its libraries may form one.
//
// The field is newer than some readers of version 1. Those refuse the lock for
// its unknown field; none can take it for a lock without requirements.
func (l *PackLock) checkRequires() error {
	listed := map[string]bool{}
	versions := map[string]int{}
	for _, a := range l.Artifacts {
		listed[a.Project+"\x00"+a.Platform] = true
		versions[a.Project+"\x00"+a.Platform]++
	}
	for _, a := range l.Artifacts {
		if a.Requires == nil {
			return fmt.Errorf("seed.lock entry %s %s has no requires ([] when it needs nothing)", a.Project, a.Version)
		}
		once := map[string]bool{}
		for _, r := range a.Requires {
			if r == a.Project {
				return fmt.Errorf("seed.lock entry %s %s requires itself", a.Project, a.Version)
			}
			if once[r] {
				return fmt.Errorf("seed.lock entry %s %s requires %s twice", a.Project, a.Version, r)
			}
			if !listed[r+"\x00"+a.Platform] {
				return fmt.Errorf("seed.lock entry %s %s requires %q, which the lock does not list for %s", a.Project, a.Version, r, a.Platform)
			}
			if versions[r+"\x00"+a.Platform] > 1 {
				return fmt.Errorf("seed.lock entry %s %s requires %s, which the lock lists in two versions for %s", a.Project, a.Version, r, a.Platform)
			}
			once[r] = true
		}
	}
	return nil
}

// Marshal is the canonical form: entries sorted, indented, newline-terminated.
func (l *PackLock) Marshal() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	c := *l
	c.Artifacts = append([]PackLockItem(nil), l.Artifacts...)
	for i := range c.Artifacts {
		r := append([]string{}, c.Artifacts[i].Requires...)
		sort.Strings(r)
		c.Artifacts[i].Requires = r
	}
	sort.Slice(c.Artifacts, func(i, j int) bool {
		a, b := c.Artifacts[i], c.Artifacts[j]
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Platform < b.Platform
	})
	b, err := marshalIndent(&c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// PackFile is one tarball produced by Pack1: <dir>/<project>/v<version>.tar.gz.
type PackFile struct {
	Project string
	Version string
	Path    string
	Digest  string
}

// ListPacks reads the tarballs of a Pack1 output directory and digests them.
// A file that is not <project>/v<version>.tar.gz is refused.
func ListPacks(dir string) ([]PackFile, error) {
	var out []PackFile
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// A hidden entry is what a killed pack1 run leaves (its staging
		// directory): unverified bytes, never signed.
		if p != dir && strings.HasPrefix(d.Name(), ".") {
			return fmt.Errorf("%s is hidden: a leftover of an interrupted run, remove it", p)
		}
		// Pack1 writes regular files. A symlink would have the bytes of another
		// file signed, or that file overwritten by the recipe.
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", p)
		}
		if d.IsDir() || strings.HasSuffix(p, ".tar.gz.recipe") {
			return nil
		}
		rel, err := relPath(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		i := strings.LastIndex(rel, "/")
		base := rel[i+1:]
		if i < 0 || !strings.HasPrefix(base, "v") || !strings.HasSuffix(base, ".tar.gz") {
			return fmt.Errorf("%s is not <project>/v<version>.tar.gz", rel)
		}
		f, err := openPack(p)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		out = append(out, PackFile{
			Project: rel[:i],
			Version: strings.TrimSuffix(base[1:], ".tar.gz"),
			Path:    p,
			Digest:  "sha256:" + hex.EncodeToString(h.Sum(nil)),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no tarball", dir)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// PackPublisher publishes one tarball. The production one runs `zpkb publish`.
type PackPublisher func(p PackFile, recipeFile string) error

// PublishPacks publishes every tarball of dir, then returns the lock that
// names them. A failed publish returns no lock: a lock must never name an
// artifact that is not in the registry. source is the seed1 image reference
// (repo@digest) the tarballs were cut from; it is written to each artifact's
// recipe file, so the artifact's build identity changes with the image.
func PublishPacks(dir, platform, registry, key, source string, publish PackPublisher) (*PackLock, error) {
	packs, err := ListPacks(dir)
	if err != nil {
		return nil, err
	}
	requires, err := MeasureRequires(packs)
	if err != nil {
		return nil, err
	}
	lock := &PackLock{Version: PackLockVersion, Registry: registry, Key: key, Source: source}
	for _, p := range packs {
		lock.Artifacts = append(lock.Artifacts, PackLockItem{p.Project, p.Version, platform, p.Digest, requires[p.Project]})
	}
	// Refuse a lock that could not be written BEFORE anything is published.
	if err := lock.Validate(); err != nil {
		return nil, err
	}
	for _, p := range packs {
		rf := p.Path + ".recipe"
		body := fmt.Sprintf("seed1-packages\nsource %s\nproject %s\nversion %s\nplatform %s\ndigest %s\n",
			source, p.Project, p.Version, platform, p.Digest)
		if err := os.WriteFile(rf, []byte(body), 0o644); err != nil {
			return nil, err
		}
		if err := publish(p, rf); err != nil {
			return nil, fmt.Errorf("publish %s %s: %w", p.Project, p.Version, err)
		}
	}
	return lock, nil
}

// WriteLock writes the canonical form of lock to path, refusing an invalid lock.
func WriteLock(path string, lock *PackLock) error {
	if lock == nil {
		return errors.New("seed.lock: no lock to write")
	}
	b, err := lock.Marshal()
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
