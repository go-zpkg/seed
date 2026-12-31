package seed

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePack(t *testing.T, dir, proj, ver, body string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(proj), "v"+ver+".tar.gz")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPublishPacksLock(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "gnu.org/make", "4.2.1", packEntry{name: "bin/make", mode: 0o755, data: "#!/usr/bin/env bash\n"})
	writeTarPack(t, dir, "gnu.org/bash", "5.2.15", packEntry{name: "bin/bash", mode: 0o755, data: "x"})
	var got []string
	lock, err := PublishPacks(dir, "linux/x86-64", "oci://r/x", "KEY", testSource, func(p PackFile, recipe string) error {
		b, err := os.ReadFile(recipe)
		if err != nil || !strings.Contains(string(b), "source "+testSource) || !strings.Contains(string(b), p.Project) {
			t.Errorf("recipe %q: %v", b, err)
		}
		got = append(got, p.Project)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(lock.Artifacts) != 2 {
		t.Fatalf("published %v, lock %v", got, lock.Artifacts)
	}
	tarball, err := os.ReadFile(filepath.Join(dir, "gnu.org", "make", "v4.2.1.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("sha256:%x", sha256.Sum256(tarball))
	b, err := lock.Marshal()
	if err != nil || !strings.Contains(string(b), want) {
		t.Fatalf("marshal: %v\n%s", err, b)
	}
	if strings.Index(string(b), `"project": "gnu.org/bash"`) > strings.Index(string(b), `"project": "gnu.org/make"`) {
		t.Error("entries are not sorted")
	}
	// What a package needs is written, and so is that it needs nothing.
	var read PackLock
	if err := json.Unmarshal(b, &read); err != nil {
		t.Fatal(err)
	}
	if r := read.Artifacts[0].Requires; r == nil || len(r) != 0 {
		t.Errorf("bash requires %#v, want []", r)
	}
	if r := read.Artifacts[1].Requires; len(r) != 1 || r[0] != "gnu.org/bash" {
		t.Errorf("make requires %v, want gnu.org/bash", r)
	}
	// A second run over the same directory still lists only the tarballs.
	if _, err := ListPacks(dir); err != nil {
		t.Errorf("recipe files confuse ListPacks: %v", err)
	}
}

func TestPublishPacksNoLockOnFailure(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "gnu.org/make", "4.2.1")
	boom := errors.New("boom")
	lock, err := PublishPacks(dir, "linux/x86-64", "oci://r/x", "K", testSource, func(PackFile, string) error { return boom })
	if lock != nil || !errors.Is(err, boom) {
		t.Fatalf("lock=%v err=%v", lock, err)
	}
}

// Packages whose needs cannot be told publish nothing.
func TestPublishPacksMeasuresBeforePublishing(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "gnu.org/make", "4.2.1", packEntry{name: "bin/make", mode: 0o755, data: "#!/usr/bin/env bash\n"})
	lock, err := PublishPacks(dir, "linux/x86-64", "oci://r/x", "K", testSource,
		func(PackFile, string) error { t.Error("published"); return nil })
	if lock != nil || err == nil || !strings.Contains(err.Error(), "needs the program bash, which no package holds") {
		t.Fatalf("lock=%v err=%v", lock, err)
	}
}

// A lock that could not be written is refused before anything is published.
func TestPublishPacksRefusesBadLockBeforePublishing(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "gnu.org/make", "4.2.1")
	n := 0
	count := func(PackFile, string) error { n++; return nil }
	if _, err := PublishPacks(dir, "linux/x86-64", "ghcr.io/not-oci", "K", testSource, count); err == nil {
		t.Error("a registry without oci:// was accepted")
	}
	if _, err := PublishPacks(dir, "linux/x86-64", "oci://r/x", "", testSource, count); err == nil {
		t.Error("an empty key was accepted")
	}
	// a source that would add lines to the recipe publishes nothing.
	if _, err := PublishPacks(dir, "linux/x86-64", "oci://r/x", "K", "r\ndigest forged@"+dg, count); err == nil {
		t.Error("a source with a newline was accepted")
	}
	if n != 0 {
		t.Errorf("%d artifact(s) published for a lock that cannot be written", n)
	}
}

func TestWriteLock(t *testing.T) {
	ok := &PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{
		{"p", "1", "linux/x86-64", "sha256:" + strings.Repeat("a", 64), []string{}},
	}}
	path := filepath.Join(t.TempDir(), "seed.lock")
	if err := WriteLock(path, ok); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); err != nil || !strings.HasSuffix(string(b), "}\n") {
		t.Errorf("lock %q %v", b, err)
	}
	bad := &PackLock{Version: 1, Registry: "oci://r/x"}
	p2 := filepath.Join(t.TempDir(), "seed.lock")
	if err := WriteLock(p2, bad); err == nil {
		t.Error("an invalid lock was written")
	}
	if _, err := os.Stat(p2); err == nil {
		t.Error("a file exists for an invalid lock")
	}
	if err := WriteLock(filepath.Join(t.TempDir(), "no", "dir", "seed.lock"), ok); err == nil {
		t.Error("an unwritable path was accepted")
	}
	p3 := filepath.Join(t.TempDir(), "seed.lock")
	if err := WriteLock(p3, nil); err == nil || !strings.Contains(err.Error(), "no lock to write") {
		t.Errorf("a nil lock: %v", err)
	}
	if _, err := os.Stat(p3); err == nil {
		t.Error("a file exists for a nil lock")
	}
}

func TestListPacksRefusals(t *testing.T) {
	if _, err := ListPacks(t.TempDir()); err == nil {
		t.Error("empty directory accepted")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "stray.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ListPacks(dir); err == nil {
		t.Error("stray file accepted")
	}
}

func TestPackLockValidate(t *testing.T) {
	ok := PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{
		{"p", "1", "linux/x86-64", "sha256:" + strings.Repeat("a", 64), []string{}},
	}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(*PackLock){
		"version":  func(l *PackLock) { l.Version = 2 },
		"registry": func(l *PackLock) { l.Registry = "ghcr.io/x" },
		"scheme":   func(l *PackLock) { l.Registry = "oci://" },
		"key":      func(l *PackLock) { l.Key = "" },
		"empty":    func(l *PackLock) { l.Artifacts = nil },
		"nosource": func(l *PackLock) { l.Source = "" },
		"tag":      func(l *PackLock) { l.Source = "ghcr.io/o/seed:latest" },
		"space":    func(l *PackLock) { l.Source = "r x@" + dg },
		"newline":  func(l *PackLock) { l.Source = "r\n@" + dg },
		"suffix":   func(l *PackLock) { l.Source = testSource + "\nx" },
		"digest":   func(l *PackLock) { l.Artifacts[0].Digest = "sha256:abc" },
		"upper":    func(l *PackLock) { l.Artifacts[0].Digest = "sha256:" + strings.Repeat("A", 64) },
		"project":  func(l *PackLock) { l.Artifacts[0].Project = "" },
		"dup": func(l *PackLock) {
			l.Artifacts = append(l.Artifacts, l.Artifacts[0])
		},
	}
	for name, f := range mut {
		l := ok
		l.Artifacts = append([]PackLockItem(nil), ok.Artifacts...)
		f(&l)
		if err := l.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The requirements are the whole graph a consumer follows, so one that is
// missing, or that leads out of the lock, is refused by name.
func TestPackLockValidateRequires(t *testing.T) {
	h := "sha256:" + strings.Repeat("a", 64)
	lock := func(requires []string) *PackLock {
		return &PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{
			{"a", "1", "linux/x86-64", h, requires},
			{"b", "1", "linux/x86-64", h, []string{"a"}}, // a cycle is no mistake
			{"c", "1", "linux/x86-64", h, []string{}},
			{"d", "1", "linux/arm64", h, []string{}},
			{"e", "1", "linux/x86-64", h, []string{}}, // twice, and nobody's need
			{"e", "2", "linux/x86-64", h, []string{}},
			{"c", "2", "linux/arm64", h, []string{}}, // once per platform
		}}
	}
	if err := lock([]string{"c", "b"}).Validate(); err != nil {
		t.Fatal(err)
	}
	for want, requires := range map[string][]string{
		"has no requires ([] when it needs nothing)": nil,
		"requires itself":  {"b", "a"},
		"requires b twice": {"b", "c", "b"},
		"requires e, which the lock lists in two versions for linux/x86-64": {"e"},
		`requires "x", which the lock does not list for linux/x86-64`:       {"x"},
		`requires "d", which the lock does not list for linux/x86-64`:       {"d"},
		`requires "b 1", which the lock does not list for linux/x86-64`:     {"b 1"},
	} {
		if err := lock(requires).Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want %q", requires, err, want)
		}
	}
}

// Marshal sorts what it writes and leaves the lock it was given alone.
func TestPackLockMarshalSortsRequires(t *testing.T) {
	h := "sha256:" + strings.Repeat("a", 64)
	l := &PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{
		{"a", "1", "linux/x86-64", h, []string{"c", "b"}},
		{"b", "1", "linux/x86-64", h, []string{}},
		{"c", "1", "linux/x86-64", h, []string{}},
	}}
	b, err := l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var read PackLock
	if err := json.Unmarshal(b, &read); err != nil {
		t.Fatal(err)
	}
	if r := read.Artifacts[0].Requires; len(r) != 2 || r[0] != "b" || r[1] != "c" {
		t.Errorf("written requires %v", r)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("a null was written:\n%s", b)
	}
	if r := l.Artifacts[0].Requires; r[0] != "c" {
		t.Errorf("the caller's list was reordered: %v", r)
	}
}

// An empty field and a malformed one are different mistakes: each refusal says
// which, for each of the three fields.
func TestPackLockValidateNamesTheBadField(t *testing.T) {
	fields := map[string]func(*PackLockItem, string){
		"project":  func(a *PackLockItem, s string) { a.Project = s },
		"version":  func(a *PackLockItem, s string) { a.Version = s },
		"platform": func(a *PackLockItem, s string) { a.Platform = s },
	}
	bad := map[string]string{
		"":        "is incomplete",
		"a b":     "a name holds more than",
		"a\nb":    "a name holds more than",
		"../x":    "a name holds more than",
		"a/../b":  "a name holds more than",
		"a//b":    "a name holds more than",
		"/a":      "a name holds more than",
		"a/":      "a name holds more than",
		".hidden": "a name holds more than",
	}
	for field, set := range fields {
		for value, want := range bad {
			l := PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{
				{"p", "1", "linux/x86-64", "sha256:" + strings.Repeat("a", 64), []string{}},
			}}
			set(&l.Artifacts[0], value)
			if err := l.Validate(); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s %q: %v, want %q", field, value, err, want)
			}
		}
	}
}
