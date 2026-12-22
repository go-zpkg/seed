package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/seed/internal/seed"
	"github.com/google/go-containerregistry/pkg/registry"
)

// published pushes a small tree as host/o/r:t, signed by a fresh key whose
// public half is the pin, and returns what a test needs to pull it back.
type published struct {
	host, ref, pin, digest string
	env                    func(string) string
	tree                   string
}

func publishTree(t *testing.T) published {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	p := published{host: strings.TrimPrefix(srv.URL, "http://"), pin: kp.PublicKeyString(), env: envKey(kp.SecretKeyFile("t"))}
	p.ref = p.host + "/o/r:t"
	p.tree = filepath.Join(t.TempDir(), "tree")
	put(t, filepath.Join(p.tree, "a", "f"), "payload")
	put(t, filepath.Join(p.tree, "g"), "other")
	refOut := filepath.Join(t.TempDir(), "ref")
	if _, err := runPinned(t, p.env, p.pin, "publish", "--ref", p.ref, "--dir", p.tree, "--ref-out", refOut); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(refOut)
	if err != nil {
		t.Fatal(err)
	}
	p.digest = strings.TrimSpace(string(b))[strings.Index(string(b), "@")+1:]
	return p
}

func TestImagePullAndRefOut(t *testing.T) {
	p := publishTree(t)
	dst := filepath.Join(t.TempDir(), "rootfs")
	refOut := filepath.Join(t.TempDir(), "base-ref")
	out, err := runPinned(t, noEnv, p.pin, "image", "pull", "--ref", p.ref, "--expect-digest", p.digest, "--dir", dst, "--ref-out", refOut)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "pulled "+p.host+"/o/r@"+p.digest) {
		t.Errorf("output: %s", out)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "a", "f")); err != nil || string(b) != "payload" {
		t.Errorf("extracted file %q %v", b, err)
	}
	b, err := os.ReadFile(refOut)
	if err != nil || string(b) != p.host+"/o/r@"+p.digest+"\n" {
		t.Errorf("ref-out %q %v", b, err)
	}

	// A wrong expected digest is refused and nothing is extracted.
	wrong := "sha256:" + strings.Repeat("0", 64)
	d2 := filepath.Join(t.TempDir(), "rootfs")
	if _, err := runPinned(t, noEnv, p.pin, "image", "pull", "--ref", p.ref, "--expect-digest", wrong, "--dir", d2); err == nil {
		t.Error("a wrong --expect-digest was accepted")
	}
	// An unwritable --ref-out is an error.
	d3 := filepath.Join(t.TempDir(), "rootfs")
	bad := filepath.Join(t.TempDir(), "no", "such", "dir", "ref")
	if _, err := runPinned(t, noEnv, p.pin, "image", "pull", "--ref", p.ref, "--dir", d3, "--ref-out", bad); err == nil {
		t.Error("an unwritable --ref-out was accepted")
	}
	// Another key does not verify.
	other, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	d4 := filepath.Join(t.TempDir(), "rootfs")
	if _, err := runPinned(t, noEnv, other.PublicKeyString(), "image", "pull", "--ref", p.ref, "--dir", d4); err == nil {
		t.Error("an image signed by another key was pulled")
	}
}

func TestVerifyRepro(t *testing.T) {
	p := publishTree(t)

	out, err := runPinned(t, noEnv, p.pin, "verify-repro", "--ref", p.ref, "--dir", p.tree, "--expect-digest", p.digest)
	if err != nil {
		t.Fatalf("identical tree: %v\n%s", err, out)
	}
	for _, want := range []string{"(signature verified)", " entries", "verdict: IDENTICAL"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	if !strings.Contains(out, "published: sha256:") || !strings.Contains(out, "replay:    sha256:") {
		t.Errorf("diffIDs not printed: %s", out)
	}

	// A different file is reported and the exit is non-zero.
	changed := filepath.Join(t.TempDir(), "tree")
	put(t, filepath.Join(changed, "a", "f"), "PAYLOAD")
	put(t, filepath.Join(changed, "g"), "other")
	put(t, filepath.Join(changed, "extra"), "x")
	out, err = runPinned(t, noEnv, p.pin, "verify-repro", "--ref", p.ref, "--dir", changed)
	if err == nil || !strings.Contains(out, "verdict: DIFFERS") {
		t.Fatalf("a changed tree: err=%v\n%s", err, out)
	}
	if !strings.Contains(out, "a/f") || !strings.Contains(out, "extra") {
		t.Errorf("differences not listed: %s", out)
	}
	// --max-diffs truncates the list.
	out, _ = runPinned(t, noEnv, p.pin, "verify-repro", "--ref", p.ref, "--dir", changed, "--max-diffs", "1")
	if !strings.Contains(out, "... and ") {
		t.Errorf("--max-diffs 1 did not truncate: %s", out)
	}

	// Local tars on both sides: identical, then different.
	tarOf := func(dir, name string) string {
		path := filepath.Join(t.TempDir(), name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := seed.TarDir(f, dir); err != nil {
			t.Fatal(err)
		}
		f.Close()
		return path
	}
	a, b := tarOf(p.tree, "a.tar"), tarOf(changed, "b.tar")
	if out, err := run(t, noEnv, "verify-repro", "--layer-tar", a, "--tar", a); err != nil || !strings.Contains(out, "verdict: IDENTICAL") {
		t.Errorf("same tar: %v %s", err, out)
	}
	if out, err := run(t, noEnv, "verify-repro", "--layer-tar", a, "--tar", b); err == nil || !strings.Contains(out, "verdict: DIFFERS") {
		t.Errorf("different tars: %v %s", err, out)
	}
}

func TestVerifyReproRefusals(t *testing.T) {
	p := publishTree(t)
	missing := filepath.Join(t.TempDir(), "missing")
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"neither side", []string{"--dir", p.tree}, "exactly one of --ref and --layer-tar"},
		{"both sides", []string{"--ref", p.ref, "--layer-tar", missing, "--dir", p.tree}, "exactly one of --ref and --layer-tar"},
		{"no replay", []string{"--ref", p.ref}, "exactly one of --dir and --tar"},
		{"both replays", []string{"--ref", p.ref, "--dir", p.tree, "--tar", missing}, "exactly one of --dir and --tar"},
		{"missing layer tar", []string{"--layer-tar", missing, "--dir", p.tree}, "no such file"},
		{"missing replay tar", []string{"--ref", p.ref, "--tar", missing}, "no such file"},
		{"missing replay dir", []string{"--ref", p.ref, "--dir", missing}, ""},
		{"wrong expected digest", []string{"--ref", p.ref, "--dir", p.tree, "--expect-digest", "sha256:" + strings.Repeat("0", 64)}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := runPinned(t, noEnv, p.pin, append([]string{"verify-repro"}, c.args...)...)
			if err == nil {
				t.Fatalf("accepted:\n%s", out)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q lacks %q", err, c.want)
			}
		})
	}
}

func TestMirrorPullRequireRefusesAnAbsentTag(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	f := newFixture(t)
	dir := filepath.Join(t.TempDir(), "m")
	args := []string{"mirror", "pull", "--ref", host + "/o/none:t", "--lb-dir", f.lb, "--mirror-dir", dir}
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin := kp.PublicKeyString()
	if out, err := runPinned(t, noEnv, pin, args...); err != nil || !strings.Contains(out, "absent") {
		t.Fatalf("without --require: %v %s", err, out)
	}
	_, err = runPinned(t, noEnv, pin, append(args, "--require")...)
	if err == nil || !strings.Contains(err.Error(), "--require") {
		t.Errorf("with --require: %v", err)
	}
}

func TestProvenanceBaseRefFileMissing(t *testing.T) {
	f := newFixture(t)
	// pass1 needs no base image, so only the read of the named file can refuse.
	args := f.provArgs(nil)
	args = append(args, "--base-ref-file", filepath.Join(t.TempDir(), "missing"))
	if _, err := run(t, noEnv, args...); err == nil {
		t.Error("a missing --base-ref-file was accepted")
	}
}

// A published layer corrupted in transit must be refused with the stream's own
// error, not reported as a comparison.
func TestVerifyReproCorruptLayer(t *testing.T) {
	inner := registry.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/blobs/") {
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
	defer srv.Close()
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	ref := host + "/o/r:t"
	tree := filepath.Join(t.TempDir(), "tree")
	put(t, filepath.Join(tree, "f"), "payload")
	if _, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", tree); err != nil {
		t.Fatal(err)
	}
	out, err := runPinned(t, noEnv, kp.PublicKeyString(), "verify-repro", "--ref", ref, "--dir", tree)
	if err == nil {
		t.Fatalf("a corrupted layer was accepted:\n%s", out)
	}
	if strings.Contains(err.Error(), "differs") {
		t.Errorf("a corrupted layer was reported as a comparison: %v", err)
	}
}

func TestPublishOutputFilesFail(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	k := envKey(keyText(t))
	d := t.TempDir()
	put(t, filepath.Join(d, "tree", "f"), "payload")
	bad := filepath.Join(d, "no", "such", "dir", "out")
	if _, err := run(t, k, "publish", "--ref", host+"/o/a:t", "--dir", filepath.Join(d, "tree"), "--ref-out", bad); err == nil {
		t.Error("an unwritable --ref-out was accepted")
	}
	if _, err := run(t, k, "publish", "--ref", host+"/o/b:t", "--dir", filepath.Join(d, "tree"), "--digest-out", bad); err == nil {
		t.Error("an unwritable --digest-out was accepted")
	}
	// --digest-out appends digest=<sha256> to an existing file.
	out := filepath.Join(d, "gh-output")
	put(t, out, "x=1\n")
	if _, err := run(t, k, "publish", "--ref", host+"/o/c:t", "--dir", filepath.Join(d, "tree"), "--digest-out", out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.HasPrefix(string(b), "x=1\ndigest=") {
		t.Errorf("digest-out %q %v", b, err)
	}
}
