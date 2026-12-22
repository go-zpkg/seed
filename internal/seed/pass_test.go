package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree makes the small rootfs the tests archive: nested directories, an
// executable, a private file, a symlink and a sticky directory.
func writeTree(t *testing.T, root string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o777))
	must(os.WriteFile(filepath.Join(root, "usr", "bin", "tool"), []byte("#!tool\n"), 0o777))
	must(os.WriteFile(filepath.Join(root, "etc"), []byte("conf"), 0o666))
	must(os.Symlink("usr/bin", filepath.Join(root, "bin")))
	must(os.Mkdir(filepath.Join(root, "tmp"), 0o777))
	// Chmod is not subject to the umask: the sticky bit and a group-write bit set
	// by hand are what a build script does.
	must(os.Chmod(filepath.Join(root, "tmp"), os.ModeSticky|0o777))
	must(os.Chmod(filepath.Join(root, "usr", "bin", "tool"), 0o775))
}

func tarBytes(t *testing.T, dir string) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := TarDir(&b, dir); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPullImageRoundTrip(t *testing.T) {
	src := t.TempDir()
	writeTree(t, src)
	want := tarBytes(t, src)
	layer := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(layer, want, 0o644); err != nil {
		t.Fatal(err)
	}
	host := regHost(t, nil)
	kp, key := testKey(t)
	ref := host + "/go-zpkg/seed0:lb-x-pass2"
	pub := publishTar(t, ref, layer, key)

	dir := filepath.Join(t.TempDir(), "target")
	res, err := PullImage(ref, kp.PublicKeyString(), pub.Digest, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Digest != pub.Digest {
		t.Errorf("digest %s, published %s", res.Digest, pub.Digest)
	}
	// Archiving what was extracted gives back the published layer: the mode bits,
	// the symlink and the sticky directory all survived.
	if got := tarBytes(t, dir); !bytes.Equal(got, want) {
		t.Errorf("re-archived tree differs from the published layer")
	}
	// And the tree seen from the registry compares clean against the local one.
	p, err := OpenPublished(ref, kp.PublicKeyString(), "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	a, err := ListTar(p.R)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ListTar(bytes.NewReader(tarBytes(t, dir)))
	if err != nil {
		t.Fatal(err)
	}
	if ds := Compare(a, b); len(ds) != 0 || a.DiffID != b.DiffID {
		t.Errorf("diffs %v, diffIDs %s %s", ds, a.DiffID, b.DiffID)
	}
}

func TestPullImageRefusesAWrongDigest(t *testing.T) {
	host := regHost(t, nil)
	kp, key := testKey(t)
	ref := host + "/go-zpkg/seed0:lb-x"
	publishTar(t, ref, flatTar(t, [][2]string{{"a", "A"}}), key)
	dir := filepath.Join(t.TempDir(), "t")
	_, err := PullImage(ref, kp.PublicKeyString(), "sha256:"+strings.Repeat("0", 64), dir, nil)
	if err == nil || !strings.Contains(err.Error(), "not the expected") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("directory created: %v", err)
	}
}

func TestPullImageRefusesANonEmptyDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PullImage("h/o/r:t", "", "", dir, nil); err == nil {
		t.Fatal("accepted")
	}
	kp, _ := testKey(t)
	if _, err := PullImage("h/o/r:t", kp.PublicKeyString(), "", dir, nil); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("got %v", err)
	}
}

// rawTar builds a tar from headers, each with the content given.
func rawTar(t *testing.T, ents []tar.Header, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i := range ents {
		h := ents[i]
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(content))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(content))
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestExtractTreeRefusals(t *testing.T) {
	d := func(n string) tar.Header { return tar.Header{Name: n + "/", Typeflag: tar.TypeDir, Mode: 0o755} }
	f := func(n string) tar.Header { return tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644} }
	l := func(n, to string) tar.Header {
		return tar.Header{Name: n, Typeflag: tar.TypeSymlink, Linkname: to, Mode: 0o777}
	}
	cases := map[string][]tar.Header{
		"dotdot":            {f("../x")},
		"dotdot inside":     {d("a"), f("a/../../x")},
		"absolute":          {f("/etc/x")},
		"not clean":         {d("a"), f("a//b")},
		"duplicate":         {f("a"), f("a")},
		"parent unlisted":   {f("a/b")},
		"through a symlink": {l("a", "/tmp"), f("a/b")},
		"hardlink":          {f("a"), {Name: "b", Typeflag: tar.TypeLink, Linkname: "a"}},
		"device":            {{Name: "n", Typeflag: tar.TypeChar}},
		"fifo":              {{Name: "n", Typeflag: tar.TypeFifo}},
	}
	for name, ents := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := ExtractTree(bytes.NewReader(rawTar(t, ents, "x")), dir)
			if err == nil {
				t.Fatal("accepted")
			}
			// Nothing may have been written outside dir.
			if _, err := os.Lstat(filepath.Join(filepath.Dir(dir), "x")); err == nil {
				t.Error("a file escaped the directory")
			}
		})
	}
}

func TestExtractTreeBounds(t *testing.T) {
	save1, save2, save3 := maxTreeEntry, maxTreeTotal, maxTreeFiles
	t.Cleanup(func() { maxTreeEntry, maxTreeTotal, maxTreeFiles = save1, save2, save3 })
	two := rawTar(t, []tar.Header{
		{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "b", Typeflag: tar.TypeReg, Mode: 0o644},
	}, "xxxx")
	for name, set := range map[string]func(){
		"entry": func() { maxTreeEntry = 3 },
		"total": func() { maxTreeTotal = 7 },
		"files": func() { maxTreeFiles = 1 },
	} {
		maxTreeEntry, maxTreeTotal, maxTreeFiles = save1, save2, save3
		set()
		if err := ExtractTree(bytes.NewReader(two), t.TempDir()); err == nil {
			t.Errorf("%s bound not enforced", name)
		}
	}
	maxTreeEntry, maxTreeTotal, maxTreeFiles = save1, save2, save3
	if err := ExtractTree(bytes.NewReader(two), t.TempDir()); err != nil {
		t.Errorf("within bounds: %v", err)
	}
}

// What follows a layer's tar is bounded: a registry cannot make a pull read for
// ever after the end marker.
func TestPullRefusesDataAfterTheTarEnd(t *testing.T) {
	save := maxTrailer
	t.Cleanup(func() { maxTrailer = save })
	maxTrailer = 64
	good := rawTar(t, []tar.Header{{Name: "a", Typeflag: tar.TypeReg, Mode: 0o644}}, "A")
	host := regHost(t, nil)
	kp, key := testKey(t)
	for name, extra := range map[string]int{"padding": 32, "flood": 4096} {
		layer := filepath.Join(t.TempDir(), "l.tar")
		if err := os.WriteFile(layer, append(append([]byte{}, good...), make([]byte, extra)...), 0o644); err != nil {
			t.Fatal(err)
		}
		ref := host + "/go-zpkg/seed0:lb-" + name
		publishTar(t, ref, layer, key)
		_, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		_, errI := PullImage(ref, kp.PublicKeyString(), "", filepath.Join(t.TempDir(), "i"), nil)
		if name == "padding" && (err != nil || errI != nil) {
			t.Errorf("padding within the bound refused: %v %v", err, errI)
		}
		if name == "flood" && (!errors.Is(err, ErrTrailer) || !errors.Is(errI, ErrTrailer)) {
			t.Errorf("flood accepted: %v %v", err, errI)
		}
		// The listing used to verify a replay is bounded the same way.
		_, errL := ListTar(bytes.NewReader(append(append([]byte{}, good...), make([]byte, extra)...)))
		if name == "flood" && !errors.Is(errL, ErrTrailer) {
			t.Errorf("ListTar flood: %v", errL)
		}
	}
}

// A registry that serves a manifest that is not a manifest gets an error, not a
// panic, for the image and for its signature.
func TestMalformedManifestsAreErrorsNotPanics(t *testing.T) {
	host := regHost(t, nil)
	kp, key := testKey(t)
	ref := host + "/go-zpkg/seed0:lb-ok"
	pub := publishTar(t, ref, flatTar(t, [][2]string{{"a", "A"}}), key)

	put := func(tag string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, "http://"+host+"/v2/go-zpkg/seed0/manifests/"+tag, strings.NewReader("this is not json"))
		req.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Skipf("the test registry refuses a malformed manifest (%d): nothing to test", resp.StatusCode)
		}
	}
	// 1. The image itself.
	put("lb-bad")
	if _, err := PullMirror(host+"/go-zpkg/seed0:lb-bad", kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil); err == nil || !strings.Contains(err.Error(), ": manifest: ") {
		t.Errorf("malformed image manifest: %v", err)
	}
	// 2. The signature of an otherwise good image.
	put("sha256-" + strings.TrimPrefix(pub.Digest, "sha256:") + ".sig")
	if _, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil); err == nil {
		t.Error("malformed signature manifest accepted")
	}
}
