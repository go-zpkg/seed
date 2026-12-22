package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/seed/internal/seed"
	"github.com/google/go-containerregistry/pkg/registry"
)

// pullFixture publishes f.mir, signed by kp, to a registry and returns the ref.
func pullFixture(t *testing.T, f fixture, kp *sign.Keypair, mirror string) (host, ref string) {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	host = strings.TrimPrefix(srv.URL, "http://")
	ref = host + "/go-zpkg/seed0-sources:lb-" + pinned
	if _, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", mirror, "--no-overwrite"); err != nil {
		t.Fatal(err)
	}
	return host, ref
}

func TestMirrorPullVerifiesAndReports(t *testing.T) {
	f := newFixture(t)
	kp, _ := sign.Generate()
	_, ref := pullFixture(t, f, kp, f.mir)
	d := t.TempDir()
	dir, status, refOut := filepath.Join(d, "mirror"), filepath.Join(d, "out"), filepath.Join(d, "ref")
	out, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", dir, "--status-out", status, "--ref-out", refOut)
	if err != nil || !strings.Contains(out, "pulled ") || !strings.Contains(out, "1 files") {
		t.Fatalf("%v %q", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.tar")); string(b) != "AAA" {
		t.Errorf("file %q", b)
	}
	if b, _ := os.ReadFile(status); string(b) != "mirror=pulled\n" {
		t.Errorf("status %q", b)
	}
	if b, _ := os.ReadFile(refOut); !strings.Contains(string(b), "/go-zpkg/seed0-sources@sha256:") {
		t.Errorf("ref-out %q", b)
	}
}

func TestMirrorPullAbsentSaysSoAndNothingElse(t *testing.T) {
	f := newFixture(t)
	kp, _ := sign.Generate()
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	ref := strings.TrimPrefix(srv.URL, "http://") + "/go-zpkg/seed0-sources:lb-" + pinned
	d := t.TempDir()
	dir, status := filepath.Join(d, "mirror"), filepath.Join(d, "out")
	os.WriteFile(status, []byte("other=1\n"), 0o644) // GITHUB_OUTPUT is appended to
	out, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", dir, "--status-out", status)
	if err != nil || !strings.Contains(out, "absent ") {
		t.Fatalf("%v %q", err, out)
	}
	if b, _ := os.ReadFile(status); string(b) != "other=1\nmirror=absent\n" {
		t.Errorf("status %q", b)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Error("directory created")
	}
	// Without --status-out it still succeeds and prints.
	if _, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", dir); err != nil {
		t.Error(err)
	}
}

func TestMirrorPullFailsClosed(t *testing.T) {
	kp, _ := sign.Generate()
	other, _ := sign.Generate()

	t.Run("signature by another key", func(t *testing.T) {
		f := newFixture(t)
		_, ref := pullFixture(t, f, other, f.mir)
		d := t.TempDir()
		dir, status := filepath.Join(d, "mirror"), filepath.Join(d, "out")
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", dir, "--status-out", status)
		if err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("%v", err)
		}
		if _, err := os.Stat(status); err == nil {
			t.Error("a status was reported")
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error("files written")
		}
	})
	t.Run("checksum mismatch under a good signature", func(t *testing.T) {
		f := newFixture(t)
		bad := t.TempDir()
		put(t, filepath.Join(bad, "a.tar"), "TAMPERED")
		_, ref := pullFixture(t, f, kp, bad)
		d := t.TempDir()
		dir, status, refOut := filepath.Join(d, "mirror"), filepath.Join(d, "out"), filepath.Join(d, "ref")
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", dir, "--status-out", status, "--ref-out", refOut)
		if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "checksum mismatch") {
			t.Fatalf("%v", err)
		}
		for _, p := range []string{dir, status, refOut} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%s left behind", p)
			}
		}
	})
	t.Run("undeclared and missing files", func(t *testing.T) {
		f := newFixture(t)
		extra := t.TempDir()
		put(t, filepath.Join(extra, "a.tar"), "AAA")
		put(t, filepath.Join(extra, "z.tar"), "stray")
		_, ref := pullFixture(t, f, kp, extra)
		dir := filepath.Join(t.TempDir(), "mirror")
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", dir)
		if err == nil || !strings.Contains(err.Error(), "undeclared: z.tar") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("registry unreachable is not absent", func(t *testing.T) {
		f := newFixture(t)
		var hits int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt64(&hits, 1)
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()
		d := t.TempDir()
		status := filepath.Join(d, "out")
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", strings.TrimPrefix(srv.URL, "http://")+"/o/r:t", "--lb-dir", f.lb, "--mirror-dir", filepath.Join(d, "m"), "--status-out", status)
		if err == nil || errors.Is(err, seed.ErrTagAbsent) {
			t.Fatalf("%v", err)
		}
		if _, err := os.Stat(status); err == nil {
			t.Error("a status was reported")
		}
	})
	t.Run("live-bootstrap checkout unreadable", func(t *testing.T) {
		var hits int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt64(&hits, 1) }))
		defer srv.Close()
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", strings.TrimPrefix(srv.URL, "http://")+"/o/r:t", "--lb-dir", filepath.Join(t.TempDir(), "none"), "--mirror-dir", filepath.Join(t.TempDir(), "m"))
		if err == nil {
			t.Error("accepted")
		}
		if hits != 0 {
			t.Errorf("%d requests before the checkout was read", hits)
		}
	})
	t.Run("status file not writable", func(t *testing.T) {
		f := newFixture(t)
		_, ref := pullFixture(t, f, kp, f.mir)
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", filepath.Join(t.TempDir(), "m"), "--status-out", filepath.Join(t.TempDir(), "no", "out"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("want the open error of the status file, got %v", err)
		}
	})
	t.Run("ref file not writable", func(t *testing.T) {
		f := newFixture(t)
		_, ref := pullFixture(t, f, kp, f.mir)
		d := t.TempDir()
		status := filepath.Join(d, "out")
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "mirror", "pull", "--ref", ref, "--lb-dir", f.lb, "--mirror-dir", filepath.Join(d, "m"), "--status-out", status, "--ref-out", filepath.Join(d, "no", "ref"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("want the write error of the ref file, got %v", err)
		}
		if _, serr := os.Stat(status); serr == nil {
			t.Error("success status written after a failed ref-out")
		}
	})
}

func TestPublishNoOverwriteFlag(t *testing.T) {
	f := newFixture(t)
	kp, _ := sign.Generate()
	host, ref := pullFixture(t, f, kp, f.mir) // first publish, with --no-overwrite
	_, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", f.mir, "--no-overwrite")
	if err == nil || !errors.Is(err, seed.ErrTagExists) {
		t.Fatalf("second publish: %v", err)
	}
	// Without the flag the tag may move (seed0 on a rebuild).
	if _, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", f.mir); err != nil {
		t.Errorf("default publish on %s: %v", host, err)
	}
}
