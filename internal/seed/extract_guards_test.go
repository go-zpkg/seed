package seed

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each refusal of ExtractTree and ListTar is pinned by the message it gives, so
// a guard that is deleted cannot be hidden behind a later error of the OS.
func TestExtractTreeRefusalMessages(t *testing.T) {
	d := func(n string) tar.Header { return tar.Header{Name: n + "/", Typeflag: tar.TypeDir, Mode: 0o755} }
	f := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644} }
	l := func(n, to string) tar.Header {
		return tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: to, Mode: 0o777}
	}
	long := strings.Repeat("n", 300)
	cases := []struct {
		name string
		ents []tar.Header
		want string
	}{
		{"duplicate file", []tar.Header{f("a"), f("a")}, "duplicate"},
		{"duplicate dir", []tar.Header{d("a"), d("a")}, "duplicate"},
		{"duplicate symlink", []tar.Header{l("a", "x"), l("a", "y")}, "duplicate"},
		{"parent unlisted", []tar.Header{f("a/b")}, "parent directory"},
		{"unsafe", []tar.Header{f("../x")}, "unsafe"},
		{"device", []tar.Header{{Name: "n", Typeflag: tar.TypeChar}}, "not dir, file or symlink"},
		{"dir name too long", []tar.Header{d(long)}, "name too long"},
		{"symlink name too long", []tar.Header{l(long, "x")}, "name too long"},
		{"file name too long", []tar.Header{f(long)}, "name too long"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ExtractTree(bytes.NewReader(rawTar(t, c.ents, "x")), t.TempDir())
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestExtractTreeRefusesAMalformedTar(t *testing.T) {
	garbage := bytes.Repeat([]byte("x"), 512)
	if err := ExtractTree(bytes.NewReader(garbage), t.TempDir()); err == nil || !strings.HasPrefix(err.Error(), "tar:") {
		t.Errorf("garbage header: %v", err)
	}
	good := rawTar(t, []tar.Header{{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644}}, "abcd")
	cut := good[:512+2] // the header says 4 bytes, 2 follow
	if err := ExtractTree(bytes.NewReader(cut), t.TempDir()); err == nil || !strings.Contains(err.Error(), `tar entry "a"`) {
		t.Errorf("truncated entry: %v", err)
	}
}

func TestListTarRefusals(t *testing.T) {
	f := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644} }
	if l, err := ListTar(bytes.NewReader(bytes.Repeat([]byte("x"), 512))); err == nil || l != nil || !strings.HasPrefix(err.Error(), "tar:") {
		t.Errorf("garbage header: %v %v", l, err)
	}
	good := rawTar(t, []tar.Header{f("a")}, "abcd")
	if l, err := ListTar(bytes.NewReader(good[:512+2])); err == nil || l != nil || !strings.Contains(err.Error(), "tar a") {
		t.Errorf("truncated entry: %v %v", l, err)
	}
	dup := rawTar(t, []tar.Header{f("a"), f("a")}, "x")
	if l, err := ListTar(bytes.NewReader(dup)); err == nil || l != nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate: %v %v", l, err)
	}
	save := maxTreeFiles
	t.Cleanup(func() { maxTreeFiles = save })
	maxTreeFiles = 2
	three := rawTar(t, []tar.Header{f("a"), f("b"), f("c")}, "x")
	if l, err := ListTar(bytes.NewReader(three)); err == nil || l != nil || !strings.Contains(err.Error(), "more than 2 entries") {
		t.Errorf("entry bound: %v %v", l, err)
	}
	// Exactly at the bound is accepted.
	two := rawTar(t, []tar.Header{f("a"), f("b")}, "x")
	if l, err := ListTar(bytes.NewReader(two)); err != nil || l.Count != 2 {
		t.Errorf("at the bound: %v %v", l, err)
	}
}

func TestOpenPublishedRefusals(t *testing.T) {
	kp, _ := testKey(t)
	if p, err := OpenPublished("not a ref", kp.PublicKeyString(), "", nil); err == nil || p != nil {
		t.Errorf("bad ref: %v %v", p, err)
	}
	host := regHost(t, nil)
	if p, err := OpenPublished(host+"/o/r:absent", kp.PublicKeyString(), "", nil); err == nil || p != nil {
		t.Errorf("absent tag: %v %v", p, err)
	}
}

func TestPullImageIntoAnUnwritableParent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	host := regHost(t, nil)
	kp, key := testKey(t)
	ref := host + "/go-zpkg/seed0:lb-ro"
	publishTar(t, ref, flatTar(t, [][2]string{{"a", "A"}}), key)
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(parent, 0o700) })
	if _, err := PullImage(ref, kp.PublicKeyString(), "", filepath.Join(parent, "sub"), nil); err == nil {
		t.Error("a directory that cannot be created was accepted")
	}
}

func TestPredicateBaseImage(t *testing.T) {
	good := "ghcr.io/go-zpkg/seed0@sha256:" + strings.Repeat("a", 64)
	in := goodInputs()
	in.Pass = "pass2"
	if _, err := Predicate(in); err == nil || !strings.Contains(err.Error(), "base image reference is required") {
		t.Errorf("pass2 without a base: %v", err)
	}
	in.BaseRef = good
	if _, err := Predicate(in); err != nil {
		t.Errorf("pass2 with a base: %v", err)
	}
	for name, bad := range map[string]string{
		"no digest":   "ghcr.io/go-zpkg/seed0:lb-x",
		"short":       "ghcr.io/go-zpkg/seed0@sha256:" + strings.Repeat("a", 63),
		"long":        "ghcr.io/go-zpkg/seed0@sha256:" + strings.Repeat("a", 65),
		"not hex":     "ghcr.io/go-zpkg/seed0@sha256:" + strings.Repeat("g", 64),
		"empty after": "ghcr.io/go-zpkg/seed0@sha256:",
	} {
		in.BaseRef = bad
		if _, err := Predicate(in); err == nil || !strings.Contains(err.Error(), "<repo>@sha256:<64 hex>") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// pass1 needs none, and takes one when given.
	in = goodInputs()
	if _, err := Predicate(in); err != nil {
		t.Errorf("pass1 without a base: %v", err)
	}
}
