package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/seed/internal/seed"
	"github.com/google/go-containerregistry/pkg/registry"
)

const pinned = "1111111111111111111111111111111111111111"

func keyText(t *testing.T) string {
	t.Helper()
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return kp.SecretKeyFile("test")
}

func envKey(k string) func(string) string {
	return func(name string) string {
		if name == "SIGNING_KEY" {
			return k
		}
		return ""
	}
}

func put(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fixture is a live-bootstrap checkout, a matching mirror and a submodule status.
type fixture struct{ lb, mir, sub, out string }

func newFixture(t *testing.T) fixture {
	t.Helper()
	d := t.TempDir()
	f := fixture{lb: filepath.Join(d, "lb"), mir: filepath.Join(d, "mir"), sub: filepath.Join(d, "status"), out: filepath.Join(d, "pred.json")}
	h := sha256.Sum256([]byte("AAA"))
	put(t, filepath.Join(f.lb, "steps", "s", "sources"), "f http://x/a.tar "+hex.EncodeToString(h[:])+"\n")
	put(t, filepath.Join(f.lb, ".git", "HEAD"), pinned+"\n")
	put(t, filepath.Join(f.lb, "seeds", "bootstrap-seeds", "hex0"), "seed")
	put(t, filepath.Join(f.mir, "a.tar"), "AAA")
	put(t, f.sub, " "+strings.Repeat("c", 40)+" seeds/bootstrap-seeds (heads/main)\n")
	return f
}

func (f fixture) provArgs(override map[string]string) []string {
	m := map[string]string{
		"lb-dir": f.lb, "lb-commit": pinned, "submodule-status": f.sub, "mirror-dir": f.mir,
		"pass": "pass1", "run-url": "https://example.test/run/1", "workflow-ref": "wf@main",
		"runner-image": "ubuntu-24.04", "out": f.out,
	}
	for k, v := range override {
		m[k] = v
	}
	args := []string{"provenance"}
	for k, v := range m {
		args = append(args, "--"+k, v)
	}
	return args
}

func TestCheckKeyAccepts(t *testing.T) {
	out, err := run(t, envKey(keyText(t)), "check-key")
	if err != nil || !strings.Contains(out, "signing key present") {
		t.Fatalf("%v %q", err, out)
	}
	// The variable name is a flag: an unset custom variable is an absent key.
	if _, err := run(t, envKey(keyText(t)), "check-key", "--key-env", "OTHER"); err == nil {
		t.Error("an unset custom variable was accepted")
	}
}

func TestKeyPinnedToThePublicHalf(t *testing.T) {
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	env := envKey(kp.SecretKeyFile("t"))
	if _, err := runPinned(t, env, kp.PublicKeyString(), "check-key"); err != nil {
		t.Errorf("the pinned key: %v", err)
	}
	_, err = runPinned(t, env, other.PublicKeyString(), "check-key")
	if err == nil || !strings.Contains(err.Error(), "is not the trusted") {
		t.Errorf("check-key with another pin: %v", err)
	}
	d := t.TempDir()
	put(t, filepath.Join(d, "f"), "x")
	_, err = runPinned(t, env, other.PublicKeyString(), "publish", "--ref", "127.0.0.1:1/o/r:t", "--dir", d)
	if err == nil || !strings.Contains(err.Error(), "is not the trusted") {
		t.Errorf("publish with another pin: %v", err)
	}
}

func TestMirrorVerifyOutAndFailures(t *testing.T) {
	f := newFixture(t)
	out, err := run(t, noEnv, "mirror", "verify", "--lb-dir", f.lb, "--mirror-dir", f.mir, "--out", f.out)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.out)
	if err != nil || !strings.Contains(string(b), "a.tar") {
		t.Fatalf("manifest not written: %v %s", err, b)
	}
	if !strings.Contains(out, "1 files") {
		t.Errorf("%q", out)
	}
	if _, err := run(t, noEnv, "mirror", "verify", "--lb-dir", f.lb, "--mirror-dir", f.mir, "--out", filepath.Join(t.TempDir(), "no", "x.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("unwritable --out: %v", err)
	}
	if _, err := run(t, noEnv, "mirror", "verify", "--lb-dir", t.TempDir(), "--mirror-dir", f.mir); err == nil || !strings.Contains(err.Error(), "not a live-bootstrap") {
		t.Errorf("not a checkout: %v", err)
	}
	if _, err := run(t, noEnv, "mirror", "verify", "--lb-dir", f.lb, "--mirror-dir", filepath.Join(t.TempDir(), "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing mirror: %v", err)
	}
	put(t, filepath.Join(f.mir, "a.tar"), "BBB")
	if _, err := run(t, noEnv, "mirror", "verify", "--lb-dir", f.lb, "--mirror-dir", f.mir); err == nil {
		t.Error("tampered mirror accepted")
	}
}

func TestProvenanceWrites(t *testing.T) {
	f := newFixture(t)
	ref := filepath.Join(t.TempDir(), "ref")
	put(t, ref, "reg.test/o/mirror@sha256:"+strings.Repeat("d", 64)+"\n")
	args := append(f.provArgs(nil), "--mirror-ref-file", ref)
	if _, err := run(t, noEnv, args...); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"reg.test/o/mirror@sha256:" + strings.Repeat("d", 64), "seeds/bootstrap-seeds", pinned} {
		if !strings.Contains(string(b), want) {
			t.Errorf("predicate lacks %q", want)
		}
	}
	// Without a ref file the predicate is still written.
	g := newFixture(t)
	if _, err := run(t, noEnv, g.provArgs(nil)...); err != nil {
		t.Fatal(err)
	}
}

func TestProvenanceSeed1Stage(t *testing.T) {
	f := newFixture(t)
	d := t.TempDir()
	base, s1 := filepath.Join(d, "base"), filepath.Join(d, "s1")
	put(t, base, "reg.test/o/pass3@sha256:"+strings.Repeat("a", 64)+"\n")
	put(t, s1, "reg.test/o/seed1-sources@sha256:"+strings.Repeat("e", 64)+"\n")
	args := append(f.provArgs(map[string]string{"pass": "cross"}),
		"--base-ref-file", base, "--sources1-ref-file", s1,
		"--command", "bash /in/cross.sh", "--workflow-commit", strings.Repeat("f", 40))
	if _, err := run(t, noEnv, args...); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"seed1-sources@sha256:" + strings.Repeat("e", 64), "bash /in/cross.sh", strings.Repeat("f", 40)} {
		if !strings.Contains(string(b), want) {
			t.Errorf("predicate lacks %q", want)
		}
	}
	// An unreadable ref file is an error, not an absent dependency.
	// (pass1 would be complete without it, so only the read error can refuse.)
	bad := append(f.provArgs(nil), "--sources1-ref-file", filepath.Join(d, "missing"))
	if _, err := run(t, noEnv, bad...); err == nil {
		t.Error("an unreadable sources1 ref file was accepted")
	}
}

func TestProvenanceRefusals(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	cases := []struct {
		name  string
		setup func(f fixture) map[string]string
		extra []string
		want  func(error) bool
	}{
		{"no HEAD", func(f fixture) map[string]string { return map[string]string{"lb-dir": t.TempDir()} }, nil,
			func(e error) bool { return errors.Is(e, fs.ErrNotExist) }},
		{"wrong checkout", func(f fixture) map[string]string { return map[string]string{"lb-commit": strings.Repeat("2", 40)} }, nil,
			func(e error) bool { return strings.Contains(e.Error(), "not the pinned") }},
		{"no status file", func(f fixture) map[string]string { return map[string]string{"submodule-status": missing} }, nil,
			func(e error) bool { return errors.Is(e, fs.ErrNotExist) }},
		{"bad status", func(f fixture) map[string]string {
			put(t, f.sub, "garbage-line-that-is-not-a-submodule-status\n")
			return nil
		}, nil, func(e error) bool { return strings.Contains(e.Error(), "line 1:") }},
		{"no seed directory", func(f fixture) map[string]string {
			put(t, f.sub, " "+strings.Repeat("c", 40)+" seeds/other (x)\n")
			return nil
		}, nil, func(e error) bool { return strings.Contains(e.Error(), "bootstrap-seeds") }},
		{"no steps", func(f fixture) map[string]string {
			if err := os.RemoveAll(filepath.Join(f.lb, "steps")); err != nil {
				t.Fatal(err)
			}
			return nil
		}, nil, func(e error) bool { return strings.Contains(e.Error(), "not a live-bootstrap") }},
		{"no mirror", func(f fixture) map[string]string { return map[string]string{"mirror-dir": missing} }, nil,
			func(e error) bool { return errors.Is(e, fs.ErrNotExist) }},
		{"tampered mirror", func(f fixture) map[string]string {
			put(t, filepath.Join(f.mir, "a.tar"), "BBB")
			return nil
		}, nil, func(e error) bool { return e != nil }},
		{"no ref file", func(f fixture) map[string]string { return nil }, []string{"--mirror-ref-file", missing},
			func(e error) bool { return errors.Is(e, fs.ErrNotExist) }},
		{"predicate refused", func(f fixture) map[string]string { return map[string]string{"run-url": ""} }, nil,
			func(e error) bool { return strings.Contains(e.Error(), "required") }},
		{"unwritable output", func(f fixture) map[string]string {
			return map[string]string{"out": filepath.Join(t.TempDir(), "no", "p.json")}
		}, nil, func(e error) bool { return errors.Is(e, fs.ErrNotExist) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			args := append(f.provArgs(c.setup(f)), c.extra...)
			_, err := run(t, noEnv, args...)
			if err == nil {
				t.Fatal("accepted")
			}
			if !c.want(err) {
				t.Errorf("wrong error: %v", err)
			}
		})
	}
}

func TestPublishKeyComesBeforeAnyBuild(t *testing.T) {
	// The directory does not exist: building would fail with ErrNotExist. The
	// refusal must be the key's.
	_, err := run(t, noEnv, "publish", "--ref", "127.0.0.1:1/o/r:t", "--dir", filepath.Join(t.TempDir(), "none"))
	if err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("%v", err)
	}
}

func TestPublishSourceFlags(t *testing.T) {
	k := envKey(keyText(t))
	d := t.TempDir()
	put(t, filepath.Join(d, "f"), "x")
	for _, args := range [][]string{
		{"publish", "--ref", "127.0.0.1:1/o/r:t"},
		{"publish", "--ref", "127.0.0.1:1/o/r:t", "--dir", d, "--file", filepath.Join(d, "f")},
	} {
		if _, err := run(t, k, args...); err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestPublishEndToEnd(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	k := envKey(keyText(t))
	d := t.TempDir()
	put(t, filepath.Join(d, "tree", "f"), "payload")
	pred := filepath.Join(d, "pred.json")
	put(t, pred, `{"buildType":"x"}`)
	refOut := filepath.Join(d, "ref")

	out, err := run(t, k, "publish", "--ref", host+"/o/r:t", "--dir", filepath.Join(d, "tree"), "--predicate", pred, "--ref-out", refOut)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"digest sha256:", "signature ", "attestation "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q: %s", want, out)
		}
	}
	b, err := os.ReadFile(refOut)
	if err != nil || !strings.HasPrefix(string(b), host+"/o/r@sha256:") || !strings.HasSuffix(string(b), "\n") {
		t.Errorf("ref-out %q %v", b, err)
	}
	// The temporary layer is gone.
	ents, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".seed-layer-") {
			t.Errorf("temporary layer left behind: %s", e.Name())
		}
	}

	// A reference without a tag: the port colon is not a tag separator.
	var tarFile = filepath.Join(d, "p.tar")
	f, err := os.Create(tarFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.TarDir(f, filepath.Join(d, "tree")); err != nil {
		t.Fatal(err)
	}
	f.Close()
	refOut2 := filepath.Join(d, "ref2")
	if _, err := run(t, k, "publish", "--ref", host+"/o/untagged", "--file", tarFile, "--ref-out", refOut2); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(refOut2)
	if err != nil || !strings.HasPrefix(string(b), host+"/o/untagged@sha256:") {
		t.Errorf("untagged ref-out %q %v", b, err)
	}
	// Without --ref-out nothing is written.
	if _, err := run(t, k, "publish", "--ref", host+"/o/r:t2", "--file", tarFile); err != nil {
		t.Fatal(err)
	}
}

func TestPublishRefusals(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	k := envKey(keyText(t))
	d := t.TempDir()
	put(t, filepath.Join(d, "tree", "f"), "payload")
	tree := filepath.Join(d, "tree")

	t.Run("predicate missing", func(t *testing.T) {
		_, err := run(t, k, "publish", "--ref", host+"/o/r:t", "--dir", tree, "--predicate", filepath.Join(d, "none"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%v", err)
		}
	})
	t.Run("predicate not JSON", func(t *testing.T) {
		bad := filepath.Join(d, "bad.json")
		put(t, bad, "{")
		_, err := run(t, k, "publish", "--ref", host+"/o/r:t", "--dir", tree, "--predicate", bad)
		if err == nil || !strings.Contains(err.Error(), "predicate:") {
			t.Errorf("%v", err)
		}
	})
	t.Run("directory missing", func(t *testing.T) {
		p := filepath.Join(d, "parent")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := run(t, k, "publish", "--ref", host+"/o/r:t", "--dir", filepath.Join(p, "none"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%v", err)
		}
		ents, _ := os.ReadDir(p)
		if len(ents) != 0 {
			t.Errorf("temporary layer left behind after a failed archive: %d entries", len(ents))
		}
	})
	t.Run("no temporary file", func(t *testing.T) {
		ro := filepath.Join(d, "ro")
		put(t, filepath.Join(ro, "sub", "f"), "x")
		if err := os.Chmod(ro, 0o555); err != nil {
			t.Skip(err)
		}
		t.Cleanup(func() { os.Chmod(ro, 0o755) })
		if f, err := os.CreateTemp(ro, "probe"); err == nil {
			f.Close()
			t.Skip("directory permissions are not enforced here")
		}
		_, err := run(t, k, "publish", "--ref", host+"/o/r:t", "--dir", filepath.Join(ro, "sub"))
		if !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%v", err)
		}
	})
	t.Run("registry unreachable", func(t *testing.T) {
		if _, err := run(t, k, "publish", "--ref", "127.0.0.1:1/o/r:t", "--dir", tree); err == nil {
			t.Error("a push to a closed port succeeded")
		}
	})
	t.Run("ref-out unwritable", func(t *testing.T) {
		_, err := run(t, k, "publish", "--ref", host+"/o/r:t3", "--dir", tree, "--ref-out", filepath.Join(d, "no", "ref"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%v", err)
		}
	})
}

func TestWriteJSONFile(t *testing.T) {
	d := t.TempDir()
	if err := writeJSONFile(filepath.Join(d, "no", "x.json"), map[string]int{"a": 1}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing directory: %v", err)
	}
	if err := writeJSONFile(filepath.Join(d, "x.json"), make(chan int)); err == nil {
		t.Error("an unserialisable value was written")
	}
	if err := writeJSONFile(filepath.Join(d, "ok.json"), map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
}
