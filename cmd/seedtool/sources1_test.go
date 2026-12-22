package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/registry"
)

// s1fix is a pin list, the key directory, a mirror and a matching artifact
// directory, all signed by one throwaway key. Every URL in the pins is a closed
// local port: a test that reaches for the network fails at once.
type s1fix struct {
	pins, keys, mirror, art string
}

func s1sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func newS1Fix(t *testing.T) s1fix {
	t.Helper()
	e, err := openpgp.NewEntity("t", "", "t@example.org", &packet.Config{Algorithm: packet.PubKeyAlgoEd25519})
	if err != nil {
		t.Fatal(err)
	}
	fpr := hex.EncodeToString(e.PrimaryKey.Fingerprint)
	d := t.TempDir()
	f := s1fix{pins: filepath.Join(d, "sources.txt"), keys: filepath.Join(d, "keys"), mirror: filepath.Join(d, "mirror"), art: filepath.Join(d, "art")}

	var kb bytes.Buffer
	w, err := armor.Encode(&kb, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	w.Close()
	put(t, filepath.Join(f.keys, fpr+".asc"), kb.String())

	sign1 := func(data []byte) string {
		var b bytes.Buffer
		if err := openpgp.DetachSign(&b, e, bytes.NewReader(data), nil); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	stored, held := []byte("stored tarball"), []byte("mirror-held tarball")
	put(t, f.mirror+"/m.tar.gz", string(held))
	pins := "key " + fpr + " https://127.0.0.1:1/k https://localhost:1/k\n" +
		"src s.tar.xz " + s1sum(stored) + " " + fpr + " store https://127.0.0.1:1/s https://127.0.0.1:1/s.sig\n" +
		"src m.tar.gz " + s1sum(held) + " " + fpr + " mirror https://127.0.0.1:1/m https://127.0.0.1:1/m.sig\n"
	put(t, f.pins, pins)
	put(t, f.art+"/s.tar.xz", string(stored))
	put(t, f.art+"/s.tar.xz.sig", sign1(stored))
	put(t, f.art+"/m.tar.gz.sig", sign1(held))
	put(t, f.art+"/PINS", pins)
	return f
}

func (f s1fix) args(sub string, more ...string) []string {
	return append([]string{"sources1", sub, "--pins", f.pins, "--keys", f.keys, "--mirror-dir", f.mirror}, more...)
}

func TestSources1Verify(t *testing.T) {
	f := newS1Fix(t)
	out, err := run(t, noEnv, f.args("verify", "--dir", f.art)...)
	if err != nil || !strings.Contains(out, "2 sources verified in "+f.art) {
		t.Fatalf("%v %q", err, out)
	}

	t.Run("tampered tarball", func(t *testing.T) {
		p := filepath.Join(f.art, "s.tar.xz")
		put(t, p, "evil")
		defer put(t, p, "stored tarball")
		if _, err := run(t, noEnv, f.args("verify", "--dir", f.art)...); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("no signer key", func(t *testing.T) {
		empty := t.TempDir()
		_, err := run(t, noEnv, "sources1", "verify", "--pins", f.pins, "--keys", empty, "--mirror-dir", f.mirror, "--dir", f.art)
		if err == nil {
			t.Fatal("accepted without the signer's key")
		}
	})
	t.Run("unreadable pins", func(t *testing.T) {
		_, err := run(t, noEnv, "sources1", "verify", "--pins", filepath.Join(t.TempDir(), "none"), "--keys", f.keys, "--dir", f.art)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("malformed pins", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "p")
		put(t, bad, "src only-one-field\n")
		if _, err := run(t, noEnv, "sources1", "verify", "--pins", bad, "--keys", f.keys, "--dir", f.art); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("unreadable keys", func(t *testing.T) {
		bad := t.TempDir()
		put(t, filepath.Join(bad, "x.asc"), "not a key")
		if _, err := run(t, noEnv, "sources1", "verify", "--pins", f.pins, "--keys", bad, "--dir", f.art); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("no mirror dir for a mirror-held source", func(t *testing.T) {
		if _, err := run(t, noEnv, "sources1", "verify", "--pins", f.pins, "--keys", f.keys, "--dir", f.art); err == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("--dir is required", func(t *testing.T) {
		if _, err := run(t, noEnv, f.args("verify")...); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestSources1FetchRefusals(t *testing.T) {
	f := newS1Fix(t)
	t.Run("a non-empty directory is refused and kept", func(t *testing.T) {
		d := t.TempDir()
		put(t, filepath.Join(d, "keep"), "mine")
		if _, err := run(t, noEnv, f.args("fetch", "--dir", d)...); err == nil {
			t.Fatal("accepted")
		}
		if b, _ := os.ReadFile(filepath.Join(d, "keep")); string(b) != "mine" {
			t.Fatal("the directory was destroyed")
		}
	})
	t.Run("an unreachable upstream fails and leaves nothing", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "o")
		if _, err := run(t, noEnv, f.args("fetch", "--dir", d)...); err == nil {
			t.Fatal("accepted")
		}
		if _, err := os.Stat(d); err == nil {
			t.Fatal("partial directory left")
		}
	})
	t.Run("unreadable pins", func(t *testing.T) {
		_, err := run(t, noEnv, "sources1", "fetch", "--pins", filepath.Join(t.TempDir(), "none"), "--keys", f.keys, "--dir", filepath.Join(t.TempDir(), "o"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("--dir is required", func(t *testing.T) {
		if _, err := run(t, noEnv, f.args("fetch")...); err == nil {
			t.Fatal("accepted")
		}
	})
}

func TestSources1Keys(t *testing.T) {
	f := newS1Fix(t)
	out := filepath.Join(t.TempDir(), "k")
	if _, err := run(t, noEnv, "sources1", "keys", "--pins", f.pins, "--out", out); err == nil {
		t.Fatal("unreachable hosts accepted")
	}
	if _, err := run(t, noEnv, "sources1", "keys", "--pins", filepath.Join(t.TempDir(), "none"), "--out", out); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%v", err)
	}
}

func publishArtifact(t *testing.T, kp *sign.Keypair, ref, dir string) {
	t.Helper()
	if _, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", dir, "--no-overwrite"); err != nil {
		t.Fatal(err)
	}
}

func TestSources1Pull(t *testing.T) {
	f := newS1Fix(t)
	kp, _ := sign.Generate()
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	pull := func(t *testing.T, ref string, more ...string) (string, error) {
		return runPinned(t, noEnv, kp.PublicKeyString(), f.args("pull", append([]string{"--ref", ref}, more...)...)...)
	}

	t.Run("absent", func(t *testing.T) {
		d := t.TempDir()
		status := filepath.Join(d, "out")
		put(t, status, "other=1\n")
		dir := filepath.Join(d, "s")
		out, err := pull(t, host+"/o/none:t", "--dir", dir, "--status-out", status)
		if err != nil || !strings.Contains(out, "absent ") {
			t.Fatalf("%v %q", err, out)
		}
		if b, _ := os.ReadFile(status); string(b) != "other=1\nsources=absent\n" {
			t.Errorf("status %q", b)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error("directory created")
		}
	})

	t.Run("pulled and re-verified", func(t *testing.T) {
		ref := host + "/o/good:t"
		publishArtifact(t, kp, ref, f.art)
		d := t.TempDir()
		dir, status, refOut := filepath.Join(d, "s"), filepath.Join(d, "out"), filepath.Join(d, "ref")
		out, err := pull(t, ref, "--dir", dir, "--status-out", status, "--ref-out", refOut)
		if err != nil || !strings.Contains(out, "pulled ") || !strings.Contains(out, "2 sources") {
			t.Fatalf("%v %q", err, out)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "s.tar.xz")); string(b) != "stored tarball" {
			t.Errorf("tarball %q", b)
		}
		if b, _ := os.ReadFile(status); string(b) != "sources=pulled\n" {
			t.Errorf("status %q", b)
		}
		if b, _ := os.ReadFile(refOut); !strings.Contains(string(b), "/o/good@sha256:") {
			t.Errorf("ref-out %q", b)
		}
	})

	t.Run("a signed but tampered artifact is refused and removed", func(t *testing.T) {
		bad := t.TempDir()
		for _, n := range []string{"s.tar.xz", "s.tar.xz.sig", "m.tar.gz.sig", "PINS"} {
			b, _ := os.ReadFile(filepath.Join(f.art, n))
			put(t, filepath.Join(bad, n), string(b))
		}
		put(t, filepath.Join(bad, "s.tar.xz"), "evil")
		ref := host + "/o/bad:t"
		publishArtifact(t, kp, ref, bad)
		d := t.TempDir()
		dir, status, refOut := filepath.Join(d, "s"), filepath.Join(d, "out"), filepath.Join(d, "ref")
		_, err := pull(t, ref, "--dir", dir, "--status-out", status, "--ref-out", refOut)
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Fatalf("%v", err)
		}
		for _, p := range []string{dir, status, refOut} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%s left behind", p)
			}
		}
	})

	t.Run("signed by another key", func(t *testing.T) {
		other, _ := sign.Generate()
		ref := host + "/o/other:t"
		publishArtifact(t, other, ref, f.art)
		dir := filepath.Join(t.TempDir(), "s")
		if _, err := pull(t, ref, "--dir", dir); err == nil {
			t.Fatal("accepted")
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error("files written")
		}
	})

	t.Run("registry unreachable is not absent", func(t *testing.T) {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
		defer bad.Close()
		status := filepath.Join(t.TempDir(), "out")
		_, err := pull(t, strings.TrimPrefix(bad.URL, "http://")+"/o/r:t", "--dir", filepath.Join(t.TempDir(), "s"), "--status-out", status)
		if err == nil {
			t.Fatal("accepted")
		}
		if strings.Contains(err.Error(), "refused") {
			t.Fatalf("the registry failure was reported as a verification refusal: %v", err)
		}
		if _, err := os.Stat(status); err == nil {
			t.Error("a status was reported")
		}
	})

	t.Run("unreadable pins fail before any request", func(t *testing.T) {
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "sources1", "pull", "--pins", filepath.Join(t.TempDir(), "none"), "--keys", f.keys, "--ref", host+"/o/good:t", "--dir", filepath.Join(t.TempDir(), "s"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("unreadable keys fail before any request", func(t *testing.T) {
		bad := t.TempDir()
		put(t, filepath.Join(bad, "x.asc"), "not a key")
		dir := filepath.Join(t.TempDir(), "s")
		_, err := runPinned(t, noEnv, kp.PublicKeyString(), "sources1", "pull", "--pins", f.pins, "--keys", bad, "--mirror-dir", f.mirror, "--ref", host+"/o/good:t", "--dir", dir)
		if err == nil {
			t.Fatal("accepted")
		}
		if strings.Contains(err.Error(), "refused") {
			t.Fatalf("a key-loading failure was reported as a verification refusal: %v", err)
		}
		if _, serr := os.Stat(dir); serr == nil {
			t.Error("the artifact was pulled despite unreadable keys")
		}
	})
	t.Run("ref file not writable", func(t *testing.T) {
		d := t.TempDir()
		status := filepath.Join(d, "out")
		_, err := pull(t, host+"/o/good:t", "--dir", filepath.Join(d, "s"), "--status-out", status, "--ref-out", filepath.Join(d, "no", "ref"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("want the write error, got %v", err)
		}
		if _, serr := os.Stat(status); serr == nil {
			t.Error("success status written after a failed ref-out")
		}
	})
	t.Run("--ref and --dir are required", func(t *testing.T) {
		if _, err := runPinned(t, noEnv, kp.PublicKeyString(), f.args("pull", "--dir", "x")...); err == nil {
			t.Error("no --ref accepted")
		}
		if _, err := runPinned(t, noEnv, kp.PublicKeyString(), f.args("pull", "--ref", host+"/o/good:t")...); err == nil {
			t.Error("no --dir accepted")
		}
	})
}
