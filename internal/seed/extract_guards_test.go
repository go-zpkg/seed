package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
		// Case names must not hold the expected words: t.TempDir embeds the name
		// in the path, and an OS error quotes the path.
		{"file twice", []tar.Header{f("a"), f("a")}, "duplicate"},
		{"dir twice", []tar.Header{d("a"), d("a")}, "duplicate"},
		{"symlink twice", []tar.Header{l("a", "x"), l("a", "y")}, "duplicate"},
		{"parent unlisted", []tar.Header{f("a/b")}, "parent directory"},
		{"unsafe", []tar.Header{f("../x")}, "unsafe"},
		{"device", []tar.Header{{Name: "n", Typeflag: tar.TypeChar}}, "not dir, file or symlink"},
		// The OS error of the creation, not the one a later chmod of the same path gives.
		{"long dir", []tar.Header{d(long)}, "mkdir "},
		{"long link", []tar.Header{l(long, "x")}, "symlink "},
		{"long file", []tar.Header{f(long)}, "open "},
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

// A NUL in a link target is refused by the tar reader itself (parsePAXRecord),
// which is why ExtractTree has no check of its own: this pins that assumption.
func TestTarReaderRefusesANULInALinkTarget(t *testing.T) {
	rec := "16 linkpath=a\x00b\n"
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	// The writer refuses to encode an extended header: write a regular entry,
	// then turn its type into 'x' and redo the header checksum.
	if err := tw.WriteHeader(&tar.Header{Name: "pax", Typeflag: tar.TypeReg, Size: int64(len(rec)), Mode: 0o644, Format: tar.FormatUSTAR}); err != nil {
		t.Fatal(err)
	}
	tw.Write([]byte(rec))
	if err := tw.WriteHeader(&tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "x", Mode: 0o777}); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	raw := b.Bytes()
	raw[156] = tar.TypeXHeader
	copy(raw[148:156], "        ")
	sum := 0
	for _, c := range raw[:512] {
		sum += int(c)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	err := ExtractTree(bytes.NewReader(raw), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "invalid tar header") {
		t.Fatalf("got %v", err)
	}
}

// Failures of chmod, chtimes and close on a tree the process owns cannot be
// provoked by a healthy filesystem; each is forced and must surface.
func TestExtractTreeSurfacesTheOSFailures(t *testing.T) {
	boom := errBoom
	d := tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755}
	f := tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644}
	failClose := func(name string) (io.WriteCloser, error) {
		real, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		return closeFails{real}, nil
	}
	cases := []struct {
		name string
		ents []tar.Header
		set  func(restore func())
	}{
		{"dir chmod", []tar.Header{d}, func(r func()) { chmodFn = func(string, os.FileMode) error { return boom } }},
		{"dir chtimes", []tar.Header{d}, func(r func()) { chtimeFn = func(string, time.Time, time.Time) error { return boom } }},
		{"file chmod", []tar.Header{f}, func(r func()) { chmodFn = func(string, os.FileMode) error { return boom } }},
		{"file chtimes", []tar.Header{f}, func(r func()) { chtimeFn = func(string, time.Time, time.Time) error { return boom } }},
		{"file close", []tar.Header{f}, func(r func()) { createFn = failClose }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sc, st, sf := chmodFn, chtimeFn, createFn
			t.Cleanup(func() { chmodFn, chtimeFn, createFn = sc, st, sf })
			c.set(nil)
			err := ExtractTree(bytes.NewReader(rawTar(t, c.ents, "x")), t.TempDir())
			if !errors.Is(err, boom) {
				t.Fatalf("got %v, want boom", err)
			}
		})
	}
}

type closeFails struct{ *os.File }

func (c closeFails) Close() error {
	c.File.Close()
	return errBoom
}

var errBoom = errors.New("boom")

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
	if p, err := OpenPublished("not a ref", kp.PublicKeyString(), "", nil); err == nil || p != nil || !strings.Contains(err.Error(), "reference") {
		t.Errorf("bad ref: %v %v", p, err)
	}
	if p, err := OpenPublished("h/o/r:t", "", "", nil); err == nil || p != nil || !strings.Contains(err.Error(), "no trusted public key") {
		t.Errorf("no pin: %v %v", p, err)
	}
	host := regHost(t, nil)
	if p, err := OpenPublished(host+"/o/r:absent", kp.PublicKeyString(), "", nil); !errors.Is(err, ErrTagAbsent) || p != nil {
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
	// The refusal of the creation itself, not the later failure of the extraction.
	if _, err := PullImage(ref, kp.PublicKeyString(), "", filepath.Join(parent, "sub"), nil); err == nil || !strings.Contains(err.Error(), "mkdir ") {
		t.Errorf("a directory that cannot be created: %v", err)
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
		"no repo":     "@sha256:" + strings.Repeat("a", 64),
	} {
		in.BaseRef = bad
		if _, err := Predicate(in); err == nil || !strings.Contains(err.Error(), "<repo>@sha256:<64 hex>") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// pass1 needs none, and refuses one.
	in = goodInputs()
	if _, err := Predicate(in); err != nil {
		t.Errorf("pass1 without a base: %v", err)
	}
	in.BaseRef = good
	if _, err := Predicate(in); err == nil || !strings.Contains(err.Error(), "pass1 starts from the bootstrap seed") {
		t.Errorf("pass1 with a base: %v", err)
	}
}

func TestListTarBoundsWhatTheDigestHasNotCheckedYet(t *testing.T) {
	f := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644} }
	ln := func(n, to string) tar.Header {
		return tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: to, Mode: 0o777}
	}
	saveE, saveT, saveN := maxTreeEntry, maxTreeTotal, maxListName
	t.Cleanup(func() { maxTreeEntry, maxTreeTotal, maxListName = saveE, saveT, saveN })
	maxTreeEntry, maxTreeTotal, maxListName = 3, 6, 4

	// Exactly at each bound is accepted.
	if l, err := ListTar(bytes.NewReader(rawTar(t, []tar.Header{f("abcd"), f("wxyz")}, "abc"))); err != nil || l.Count != 2 {
		t.Errorf("at the bounds: %v %v", l, err)
	}
	if l, err := ListTar(bytes.NewReader(rawTar(t, []tar.Header{ln("a", "abcd")}, ""))); err != nil || l.Count != 1 {
		t.Errorf("link at the bound: %v %v", l, err)
	}
	cases := []struct {
		name string
		tar  []byte
		want string
	}{
		{"entry", rawTar(t, []tar.Header{f("a")}, "abcd"), "entry limit"},
		{"total", rawTar(t, []tar.Header{f("a"), f("b"), f("c")}, "abc"), "in total"},
		{"name", rawTar(t, []tar.Header{f("abcde")}, "x"), "longer than 4 bytes"},
		{"link", rawTar(t, []tar.Header{ln("a", "abcde")}, ""), "longer than 4 bytes"},
	}
	for _, c := range cases {
		if l, err := ListTar(bytes.NewReader(c.tar)); err == nil || l != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %v", c.name, l, err)
		}
	}
}

func TestDiscardRemovesAReadOnlyTree(t *testing.T) {
	for _, created := range []bool{true, false} {
		root := filepath.Join(t.TempDir(), "r")
		if err := os.MkdirAll(filepath.Join(root, "d", "e"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "d", "e", "f"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{filepath.Join(root, "d", "e"), filepath.Join(root, "d")} {
			if err := os.Chmod(p, 0o500); err != nil {
				t.Fatal(err)
			}
		}
		if err := discard(root, created); err != nil {
			t.Fatalf("created=%v: %v", created, err)
		}
		ents, err := os.ReadDir(root)
		if created && err == nil {
			t.Errorf("created: %s still exists", root)
		}
		if !created && (err != nil || len(ents) != 0) {
			t.Errorf("not created: want an empty directory, got %v %v", ents, err)
		}
	}
}

func TestDiscardReportsWhatItCannotRemove(t *testing.T) {
	save := removeAllFn
	t.Cleanup(func() { removeAllFn = save })
	removeAllFn = func(string) error { return errBoom }
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, created := range []bool{true, false} {
		if err := discard(root, created); !errors.Is(err, errBoom) {
			t.Errorf("created=%v: %v", created, err)
		}
	}
	if err := discard(filepath.Join(root, "absent"), false); err == nil {
		t.Error("a directory that cannot be read is an error")
	}
}

func TestPullImageReportsAFailedCleanup(t *testing.T) {
	host := regHost(t, nil)
	kp, key := testKey(t)
	ref := host + "/go-zpkg/seed0:lb-junk"
	good := rawTar(t, []tar.Header{{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644}}, "A")
	file := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(file, append(good, bytes.Repeat([]byte{'z'}, 4096)...), 0o600); err != nil {
		t.Fatal(err)
	}
	publishTar(t, ref, file, key)
	saveT, saveR := maxTrailer, removeAllFn
	t.Cleanup(func() { maxTrailer, removeAllFn = saveT, saveR })
	maxTrailer = 64
	removeAllFn = func(string) error { return errBoom }
	_, err := PullImage(ref, kp.PublicKeyString(), "", filepath.Join(t.TempDir(), "out"), nil)
	if !errors.Is(err, ErrTrailer) || !errors.Is(err, errBoom) {
		t.Errorf("want both the refusal and the failed cleanup: %v", err)
	}
}
