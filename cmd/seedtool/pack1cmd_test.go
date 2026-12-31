package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/go-zpkg/seed/internal/seed"
)

// publishLayerTree publishes a tree holding the given files as host/o/r:t and
// returns the ref, the pin and the manifest digest. corrupt flips the last byte
// of every layer blob served, after the tar has ended.
func publishLayerTree(t *testing.T, files []string, corrupt bool) (ref, pin, digest string) {
	t.Helper()
	inner := registry.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !corrupt || r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/blobs/") {
			inner.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		inner.ServeHTTP(rec, r)
		body := rec.Body.Bytes()
		if len(body) > 0 && body[0] != '{' {
			body[len(body)-1] ^= 0xff
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ref = strings.TrimPrefix(srv.URL, "http://") + "/o/r:t"
	tree := filepath.Join(t.TempDir(), "tree")
	for _, f := range files {
		put(t, filepath.Join(tree, f), "payload")
	}
	refOut := filepath.Join(t.TempDir(), "ref")
	if _, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", tree, "--ref-out", refOut); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(refOut)
	if err != nil {
		t.Fatal(err)
	}
	return ref, kp.PublicKeyString(), strings.TrimSpace(string(b))[strings.Index(string(b), "@")+1:]
}

// noPanic runs the command and turns a panic into a test failure that names
// what went wrong: a refusal must come back as an error, never as a crash.
func noPanic(t *testing.T, pin string, args ...string) (out string, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%v crashed instead of refusing: %v", args, r)
			err = nil
		}
	}()
	return runPinned(t, noEnv, pin, args...)
}

// oneFilePerRule is a layer holding one file under the first prefix of every
// owning rule of the table.
func oneFilePerRule() []string { return oneFilePer(seed.Seed1Rules) }

func oneFilePer(rules []seed.Pack1Rule) []string {
	var files []string
	for _, r := range rules {
		switch {
		case r.Drop:
		case len(r.Prefixes) > 0:
			files = append(files, "usr/"+r.Prefixes[0]+"/f")
		case len(r.Globs) > 0 && !strings.ContainsAny(r.Globs[0], "*?["):
			files = append(files, "usr/"+r.Globs[0])
		}
	}
	return files
}

func TestPack1Command(t *testing.T) {
	ref, pin, digest := publishLayerTree(t, oneFilePerRule(), false)
	out := filepath.Join(t.TempDir(), "out")
	got, err := runPinned(t, noEnv, pin, "image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", out)
	if err != nil {
		t.Fatalf("a layer with a file for every rule was refused: %v", err)
	}
	if !strings.Contains(got, "split ") {
		t.Errorf("output: %s", got)
	}
}

// --table picks the table: each image is cut by its own and refused by the other.
func TestPack1CommandTable(t *testing.T) {
	ref, pin, digest := publishLayerTree(t, oneFilePer(seed.ToolsRules), false)
	run := func(table ...string) (string, error) {
		args := []string{"image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", filepath.Join(t.TempDir(), "out")}
		return noPanic(t, pin, append(args, table...)...)
	}
	got, err := run("--table", "tools")
	if err != nil {
		t.Fatalf("the tools image was refused by its own table: %v", err)
	}
	for _, want := range []string{"perl.org@5.44.0: ", "gnu.org/autoconf@2.73: "} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q: %s", want, got)
		}
	}
	if _, err := run(); !errors.Is(err, seed.ErrUnclaimed) {
		t.Errorf("the default table cut a tools image: err = %v", err)
	}
	if _, err := run("--table", "seed2"); err == nil || !strings.Contains(err.Error(), "--table") {
		t.Errorf("unknown table: err = %v", err)
	}
}

// A layer that lacks the files of a rule is not the image the table was written
// for: refused, and nothing is left in --out.
func TestPack1CommandRefusesAMissingProject(t *testing.T) {
	ref, pin, digest := publishLayerTree(t, []string{"usr/share/doc/x/f"}, false)
	out := filepath.Join(t.TempDir(), "out")
	_, err := noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", out)
	if err == nil || !strings.Contains(err.Error(), "claim nothing") {
		t.Fatalf("want the empty-rule refusal, got %v", err)
	}
	if es, _ := os.ReadDir(out); len(es) != 0 {
		t.Errorf("a refused run left %d entries in --out", len(es))
	}
}

func TestPack1CommandRefusals(t *testing.T) {
	ref, pin, digest := publishLayerTree(t, []string{"a/f", "g"}, false)
	wrong := "sha256:" + strings.Repeat("0", 64)
	if _, err := noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", wrong, "--out", filepath.Join(t.TempDir(), "o")); err == nil {
		t.Error("a wrong --expect-digest was accepted")
	}
	// An empty or malformed digest would disable the pin: all are refused.
	for _, bad := range []string{"", "sha256:", "sha256:" + strings.Repeat("g", 64), strings.Repeat("0", 64), "sha256:" + strings.Repeat("0", 63)} {
		if _, err := noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", bad, "--out", filepath.Join(t.TempDir(), "o")); err == nil || !strings.Contains(err.Error(), "64 hex digits") {
			t.Errorf("--expect-digest %q: err = %v", bad, err)
		}
	}
	// Unclaimed paths refuse the run and are written to --unclaimed-out.
	list := filepath.Join(t.TempDir(), "unclaimed")
	if _, err := noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", filepath.Join(t.TempDir(), "o"), "--unclaimed-out", list); err == nil {
		t.Error("unclaimed paths were accepted")
	}
	b, err := os.ReadFile(list)
	if err != nil || !strings.Contains(string(b), `a/f"`+"\n") {
		t.Errorf("unclaimed list %q %v", b, err)
	}
	// Without --unclaimed-out no list is written.
	if _, err := noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", filepath.Join(t.TempDir(), "o")); err == nil {
		t.Error("unclaimed paths were accepted without a list file")
	}
	// An unwritable --unclaimed-out adds its own error to the refusal.
	bad := filepath.Join(t.TempDir(), "no", "such", "dir", "l")
	_, err = noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", filepath.Join(t.TempDir(), "o"), "--unclaimed-out", bad)
	if err == nil || !strings.Contains(err.Error(), "no such") {
		t.Errorf("unwritable --unclaimed-out not reported: %v", err)
	}
}

func TestPack1CommandCorruptLayer(t *testing.T) {
	ref, pin, digest := publishLayerTree(t, oneFilePerRule(), true)
	out := filepath.Join(t.TempDir(), "out")
	got, err := noPanic(t, pin, "image", "pack1", "--ref", ref, "--expect-digest", digest, "--out", out)
	if err == nil {
		t.Fatalf("a corrupted layer was accepted:\n%s", got)
	}
	if strings.Contains(err.Error(), "claim nothing") {
		t.Fatalf("the refusal must come from the digest check, not the table: %v", err)
	}
	if es, _ := os.ReadDir(out); len(es) != 0 {
		t.Errorf("a corrupted layer left %d entries in --out", len(es))
	}
	if strings.Contains(got, "split ") {
		t.Errorf("a corrupted layer was reported as split:\n%s", got)
	}
}

// packTarball is the one package of packsDir: publishing reads what it needs.
func packTarball(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	err := tw.WriteHeader(&tar.Header{Name: "gnu.org/make/v4.2.1/bin/make", Mode: 0o755, Size: 1, Typeflag: tar.TypeReg})
	if err == nil {
		_, err = tw.Write([]byte("x"))
	}
	if err := errors.Join(err, tw.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func packsDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "packs")
	put(t, filepath.Join(dir, "gnu.org", "make", "v4.2.1.tar.gz"), packTarball(t))
	return dir
}

func TestPublishPacksCommand(t *testing.T) {
	yes, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true(1)")
	}
	no, err := exec.LookPath("false")
	if err != nil {
		t.Skip("no false(1)")
	}
	keyFile := func() (path, pin string) {
		kp, err := sign.Generate()
		if err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(t.TempDir(), "signing.key")
		put(t, path, kp.SecretKeyFile("t"))
		return path, kp.PublicKeyString()
	}
	key, pin := keyFile()
	other, _ := keyFile()
	src := "ghcr.io/o/seed@sha256:" + strings.Repeat("a", 64)
	// true(1) stands for a zpkb that published; what it published is put in the
	// registry here, because the command reads it back.
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	to := "oci://" + strings.TrimPrefix(srv.URL, "http://") + "/o/p"
	serve := func(layer string) {
		t.Helper()
		img, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte(layer), types.OCILayer))
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.NewTag(strings.TrimPrefix(to, "oci://") + "/gnu.org/make:4.2.1-habc")
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.WriteIndex(ref, mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
			Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}},
		})); err != nil {
			t.Fatal(err)
		}
	}
	argsWith := func(key, dir, lock, zpkb string) []string {
		return []string{"image", "publish-packs", "--dir", dir, "--to", to, "--sign-key", key, "--source", src, "--lock-out", lock, "--zpkb", zpkb}
	}
	args := func(dir, lock, zpkb string) []string { return argsWith(key, dir, lock, zpkb) }
	// A key that is not the trusted one, or none at all, publishes nothing: with
	// a zpkb that fails, reaching it would report a publish error instead.
	for name, k := range map[string]string{"other": other, "absent": filepath.Join(t.TempDir(), "none")} {
		l := filepath.Join(t.TempDir(), "seed.lock")
		_, err := noPanic(t, pin, argsWith(k, packsDir(t), l, no)...)
		if err == nil || strings.Contains(err.Error(), "publish gnu.org/make") {
			t.Errorf("%s key: err = %v", name, err)
		}
		if _, err := os.Stat(l); err == nil {
			t.Errorf("%s key: a lock was written", name)
		}
	}
	// An unreadable key is reported as such, not as a malformed one.
	if _, err := noPanic(t, pin, argsWith(filepath.Join(t.TempDir(), "none"), packsDir(t), filepath.Join(t.TempDir(), "seed.lock"), no)...); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("absent key: err = %v, want fs.ErrNotExist", err)
	}
	dir := packsDir(t)
	lock := filepath.Join(t.TempDir(), "seed.lock")
	// A registry that serves other bytes than the split wrote: no lock.
	serve("other bytes")
	if _, err := noPanic(t, pin, args(dir, lock, yes)...); err == nil || !strings.Contains(err.Error(), "serves no") {
		t.Errorf("other bytes published: err = %v", err)
	}
	if _, err := os.Stat(lock); err == nil {
		t.Error("a lock was written for bytes the registry does not serve")
	}
	serve(packTarball(t))
	out, err := runPinned(t, noEnv, pin, args(dir, lock, yes)...)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "wrote "+lock+" (1 artifacts)") {
		t.Errorf("output: %s", out)
	}
	b, err := os.ReadFile(lock)
	if err != nil || !strings.Contains(string(b), `"project": "gnu.org/make"`) || !strings.Contains(string(b), pin) {
		t.Errorf("lock %q %v", b, err)
	}

	// A failing zpkb refuses the run and no lock is written.
	lock2 := filepath.Join(t.TempDir(), "seed.lock")
	if _, err := noPanic(t, pin, args(dir, lock2, no)...); err == nil {
		t.Error("a failed publish was accepted")
	} else if !strings.Contains(err.Error(), "publish gnu.org/make") {
		t.Errorf("the publish failure was not reported as such: %v", err)
	}
	if _, err := os.Stat(lock2); err == nil {
		t.Error("a lock was written after a failed publish")
	}
	// An empty directory has nothing to lock.
	lock3 := filepath.Join(t.TempDir(), "seed.lock")
	if _, err := runPinned(t, noEnv, pin, args(t.TempDir(), lock3, yes)...); err == nil {
		t.Error("an empty pack directory was accepted")
	}
	if _, err := os.Stat(lock3); err == nil {
		t.Error("a lock was written for an empty directory")
	}
	// An unwritable --lock-out is an error.
	bad := filepath.Join(t.TempDir(), "no", "such", "dir", "seed.lock")
	if _, err := runPinned(t, noEnv, pin, args(dir, bad, yes)...); err == nil {
		t.Error("an unwritable --lock-out was accepted")
	}
}
