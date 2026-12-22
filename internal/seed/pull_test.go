package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// regHost starts an in-memory registry behind wrap (nil for none).
func regHost(t *testing.T, wrap func(http.Handler) http.Handler) string {
	t.Helper()
	var h http.Handler = registry.New()
	if wrap != nil {
		h = wrap(h)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// flatTar returns a tar of regular files, named and ordered as given.
func flatTar(t *testing.T, files [][2]string) string {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(f[1]))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "p.tar")
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func publishTar(t *testing.T, ref, tarFile, key string) Published {
	t.Helper()
	res, err := Publish(Target{Ref: ref}, tarFile, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func readDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got[e.Name()] = string(b)
	}
	return got
}

func TestPullMirrorRoundTrip(t *testing.T) {
	host := regHost(t, nil)
	kp, key := testKey(t)
	ref := host + "/go-zpkg/seed0-sources:lb-x"
	pub := publishTar(t, ref, flatTar(t, [][2]string{{"a.tar", "AAA"}, {"b.tar", "BBBB"}}), key)
	dir := filepath.Join(t.TempDir(), "mirror")
	res, err := PullMirror(ref, kp.PublicKeyString(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Digest != pub.Digest || res.Repo != host+"/go-zpkg/seed0-sources" {
		t.Errorf("result %+v, published %s", res, pub.Digest)
	}
	got := readDir(t, dir)
	if len(got) != 2 || got["a.tar"] != "AAA" || got["b.tar"] != "BBBB" {
		t.Errorf("files %v", got)
	}
	// An existing empty directory is acceptable.
	empty := t.TempDir()
	if _, err := PullMirror(ref, kp.PublicKeyString(), empty, nil); err != nil {
		t.Errorf("empty dir: %v", err)
	}
}

func TestPullMirrorAbsentTouchesNothing(t *testing.T) {
	host := regHost(t, nil)
	kp, _ := testKey(t)
	dir := filepath.Join(t.TempDir(), "mirror")
	_, err := PullMirror(host+"/go-zpkg/seed0-sources:lb-none", kp.PublicKeyString(), dir, nil)
	if !errors.Is(err, ErrTagAbsent) {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("directory created for an absent tag: %v", err)
	}
}

// Only a definitive 404 is "absent": an unreachable or refusing registry is not
// a licence to fall back to upstream.
func TestPullMirrorOtherFailuresAreNotAbsent(t *testing.T) {
	kp, _ := testKey(t)
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusTooManyRequests} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		dir := filepath.Join(t.TempDir(), "m")
		_, err := PullMirror(strings.TrimPrefix(srv.URL, "http://")+"/o/r:t", kp.PublicKeyString(), dir, nil)
		srv.Close()
		if err == nil || errors.Is(err, ErrTagAbsent) {
			t.Errorf("status %d: got %v", code, err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("status %d: directory created", code)
		}
	}
	// A refused connection too.
	_, err := PullMirror("127.0.0.1:1/o/r:t", kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
	if err == nil || errors.Is(err, ErrTagAbsent) {
		t.Errorf("connection refused: got %v", err)
	}
}

func TestPullMirrorRefusals(t *testing.T) {
	kp, key := testKey(t)
	other, _ := testKey(t)
	good := [][2]string{{"a.tar", "AAA"}}

	t.Run("wrong key", func(t *testing.T) {
		host := regHost(t, nil)
		ref := host + "/o/r:t"
		publishTar(t, ref, flatTar(t, good), key)
		dir := filepath.Join(t.TempDir(), "m")
		_, err := PullMirror(ref, other.PublicKeyString(), dir, nil)
		if err == nil || errors.Is(err, ErrTagAbsent) || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Error("files written for a bad signature")
		}
	})
	t.Run("no key pinned", func(t *testing.T) {
		var hits int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt64(&hits, 1) }))
		defer srv.Close()
		if _, err := PullMirror(strings.TrimPrefix(srv.URL, "http://")+"/o/r:t", "", filepath.Join(t.TempDir(), "m"), nil); err == nil {
			t.Error("accepted")
		}
		if hits != 0 {
			t.Errorf("%d requests without a pinned key", hits)
		}
	})
	t.Run("pin does not parse", func(t *testing.T) {
		if _, err := PullMirror("127.0.0.1:1/o/r:t", "garbage", filepath.Join(t.TempDir(), "m"), nil); err == nil || !strings.Contains(err.Error(), "trusted public key") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("untagged and unparsable refs", func(t *testing.T) {
		for _, r := range []string{"127.0.0.1:1/o/r@sha256:" + strings.Repeat("a", 64), "::bad::"} {
			if _, err := PullMirror(r, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil); err == nil {
				t.Errorf("%q accepted", r)
			}
		}
	})
	t.Run("unsigned image", func(t *testing.T) {
		host := regHost(t, nil)
		ref := host + "/o/r:t"
		// An image pushed by hand, with no signature tag beside it.
		layer, err := tarLayer(flatTar(t, good))
		if err != nil {
			t.Fatal(err)
		}
		img, err := mutate.AppendLayers(empty.Image, layer)
		if err != nil {
			t.Fatal(err)
		}
		tag, _ := name.NewTag(ref)
		if err := remote.Write(tag, img); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "m")
		_, err = PullMirror(ref, kp.PublicKeyString(), dir, nil)
		if err == nil || errors.Is(err, ErrTagAbsent) || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Error("files written for an unsigned image")
		}
	})
	t.Run("signature of another image replayed", func(t *testing.T) {
		host := regHost(t, nil)
		a := publishTar(t, host+"/o/r:a", flatTar(t, good), key)
		b := publishTar(t, host+"/o/r:b", flatTar(t, [][2]string{{"a.tar", "EVIL"}}), key)
		// Overwrite b's signature tag with a's valid signature.
		sa, _ := name.ParseReference(a.SignatureRef)
		img, err := remote.Image(sa)
		if err != nil {
			t.Fatal(err)
		}
		sb, _ := name.NewTag(b.SignatureRef)
		if err := remote.Write(sb, img); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(t.TempDir(), "m")
		_, err = PullMirror(host+"/o/r:b", kp.PublicKeyString(), dir, nil)
		if err == nil || !strings.Contains(err.Error(), "signs another image") {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Error("files written")
		}
	})
	t.Run("non-empty directory", func(t *testing.T) {
		host := regHost(t, nil)
		ref := host + "/o/r:t"
		publishTar(t, ref, flatTar(t, good), key)
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o644)
		if _, err := PullMirror(ref, kp.PublicKeyString(), dir, nil); err == nil || !strings.Contains(err.Error(), "not empty") {
			t.Errorf("got %v", err)
		}
		if got := readDir(t, dir); len(got) != 1 {
			t.Errorf("the directory was changed: %v", got)
		}
	})
	t.Run("directory path is a file", func(t *testing.T) {
		host := regHost(t, nil)
		ref := host + "/o/r:t"
		publishTar(t, ref, flatTar(t, good), key)
		f := filepath.Join(t.TempDir(), "f")
		os.WriteFile(f, []byte("x"), 0o644)
		if _, err := PullMirror(ref, kp.PublicKeyString(), f, nil); err == nil {
			t.Error("accepted")
		}
	})
}

// A signed image is still not trusted to hold anything but a flat mirror.
func TestPullMirrorRefusesWhatIsNotAFlatMirror(t *testing.T) {
	kp, key := testKey(t)
	cases := map[string][][2]string{
		"parent path":   {{"../x", "x"}},
		"nested":        {{"d/x", "x"}},
		"absolute":      {{"/etc/x", "x"}},
		"dot":           {{".", "x"}},
		"dotdot":        {{"..", "x"}},
		"backslash":     {{"a\\b", "x"}},
		"duplicate":     {{"a", "1"}, {"a", "2"}},
		"empty archive": {},
	}
	for label, files := range cases {
		t.Run(label, func(t *testing.T) {
			host := regHost(t, nil)
			ref := host + "/o/r:t"
			publishTar(t, ref, flatTar(t, files), key)
			parent := t.TempDir()
			dir := filepath.Join(parent, "m")
			_, err := PullMirror(ref, kp.PublicKeyString(), dir, nil)
			if err == nil || errors.Is(err, ErrTagAbsent) {
				t.Fatalf("got %v", err)
			}
			if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("partial mirror left behind: %v", err)
			}
			if _, err := os.Stat(filepath.Join(parent, "x")); err == nil {
				t.Error("a file escaped the directory")
			}
		})
	}
	t.Run("directory entry and symlink", func(t *testing.T) {
		for _, h := range []tar.Header{
			{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755},
			{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
			{Name: "h", Typeflag: tar.TypeLink, Linkname: "a"},
		} {
			var b bytes.Buffer
			tw := tar.NewWriter(&b)
			hh := h
			tw.WriteHeader(&hh)
			tw.Close()
			p := filepath.Join(t.TempDir(), "p.tar")
			os.WriteFile(p, b.Bytes(), 0o644)
			host := regHost(t, nil)
			ref := host + "/o/r:t"
			publishTar(t, ref, p, key)
			if _, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil); err == nil || !strings.Contains(err.Error(), "only regular files") {
				t.Errorf("%q: got %v", h.Name, err)
			}
		}
	})
	t.Run("a file already at the target name is not overwritten", func(t *testing.T) {
		// A cleared dir cannot hold one; extractFlat itself must still use O_EXCL.
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "a"), []byte("keep"), 0o644)
		err := extractFlat(bytes.NewReader(mustRead(t, flatTar(t, [][2]string{{"a", "new"}}))), dir)
		if err == nil {
			t.Error("overwrote an existing file")
		}
		if got := readDir(t, dir); got["a"] != "keep" {
			t.Errorf("%v", got)
		}
	})
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPullMirrorBounds(t *testing.T) {
	kp, key := testKey(t)
	host := regHost(t, nil)
	ref := host + "/o/r:t"
	publishTar(t, ref, flatTar(t, [][2]string{{"a", "12345"}, {"b", "12345"}}), key)
	save1, save2, save3 := maxPullEntry, maxPullTotal, maxPullFiles
	t.Cleanup(func() { maxPullEntry, maxPullTotal, maxPullFiles = save1, save2, save3 })

	for label, set := range map[string]func(){
		"entry": func() { maxPullEntry = 4 },
		"total": func() { maxPullTotal = 9 },
		"count": func() { maxPullFiles = 1 },
	} {
		maxPullEntry, maxPullTotal, maxPullFiles = save1, save2, save3
		set()
		dir := filepath.Join(t.TempDir(), "m")
		if _, err := PullMirror(ref, kp.PublicKeyString(), dir, nil); err == nil {
			t.Errorf("%s: accepted", label)
		}
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: partial mirror left behind", label)
		}
	}
	// At the limits exactly, it passes.
	maxPullEntry, maxPullTotal, maxPullFiles = 5, 10, 2
	if _, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil); err != nil {
		t.Errorf("at the bound: %v", err)
	}
}

// A layer whose bytes do not match the digest the manifest names is refused,
// even though the tar inside is well formed and was extracted without error.
func TestPullMirrorRefusesCorruptLayer(t *testing.T) {
	kp, key := testKey(t)
	var corrupt atomic.Value // layer blob path suffix
	host := regHost(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if s, _ := corrupt.Load().(string); s != "" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, s) {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				b := rec.Body.Bytes()
				if len(b) > 0 {
					b = append([]byte(nil), b...)
					b[len(b)/2] ^= 0xff
				}
				for k, v := range rec.Header() {
					w.Header()[k] = v
				}
				w.WriteHeader(rec.Code)
				w.Write(b)
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	ref := host + "/o/r:t"
	publishTar(t, ref, flatTar(t, [][2]string{{"a.tar", strings.Repeat("A", 4096)}}), key)
	tag, _ := name.NewTag(ref)
	img, err := remote.Image(tag)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := img.Manifest()
	corrupt.Store("/blobs/" + m.Layers[0].Digest.String())
	dir := filepath.Join(t.TempDir(), "m")
	if _, err := PullMirror(ref, kp.PublicKeyString(), dir, nil); err == nil {
		t.Fatal("corrupt layer accepted")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("corrupt mirror left behind")
	}
}

func TestPublishNoOverwrite(t *testing.T) {
	host := regHost(t, nil)
	_, key := testKey(t)
	ref := host + "/o/r:lb-1"
	first, err := Publish(Target{Ref: ref, NoOverwrite: true}, flatTar(t, [][2]string{{"a", "1"}}), nil, key)
	if err != nil {
		t.Fatalf("first publish: %v", err)
	}
	_, err = Publish(Target{Ref: ref, NoOverwrite: true}, flatTar(t, [][2]string{{"a", "2"}}), nil, key)
	if !errors.Is(err, ErrTagExists) {
		t.Fatalf("second publish: %v", err)
	}
	// Even the same bytes: an existing immutable tag is never written again.
	if _, err = Publish(Target{Ref: ref, NoOverwrite: true}, flatTar(t, [][2]string{{"a", "1"}}), nil, key); !errors.Is(err, ErrTagExists) {
		t.Fatalf("identical publish: %v", err)
	}
	tag, _ := name.NewTag(ref)
	d, err := remote.Head(tag)
	if err != nil || d.Digest.String() != first.Digest {
		t.Errorf("tag moved: %v %v", d, err)
	}
	// Without the flag the tag moves, as seed0 does on a rebuild.
	moved, err := Publish(Target{Ref: ref}, flatTar(t, [][2]string{{"a", "2"}}), nil, key)
	if err != nil || moved.Digest == first.Digest {
		t.Errorf("default publish: %v", err)
	}
}

// When the registry cannot say whether the tag exists, nothing is pushed.
func TestPublishNoOverwriteFailsClosed(t *testing.T) {
	var writes int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead && r.Method != http.MethodGet {
			atomic.AddInt64(&writes, 1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, key := testKey(t)
	_, err := Publish(Target{Ref: strings.TrimPrefix(srv.URL, "http://") + "/o/r:t", NoOverwrite: true}, flatTar(t, [][2]string{{"a", "1"}}), nil, key)
	if err == nil || errors.Is(err, ErrTagExists) || !strings.Contains(err.Error(), "resolve ") {
		t.Fatalf("want the resolve error, got %v", err)
	}
	if writes != 0 {
		t.Errorf("%d writes after an unreadable tag state", writes)
	}
}
