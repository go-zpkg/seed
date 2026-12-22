package seed

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// mismatchedSecret is a well-formed secret key whose stored public half belongs
// to another key: LoadSecretKey accepts it, every signature it makes is
// unverifiable.
func mismatchedSecret(t *testing.T) string {
	t.Helper()
	a, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte{}, a.ID[:]...)
	raw = append(raw, a.Private.Seed()...)
	raw = append(raw, b.Public...)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestLoadPinnedKey(t *testing.T) {
	kp, text := testKey(t)
	if _, err := LoadPinnedKey(text, kp.PublicKeyString()); err != nil {
		t.Fatalf("the right pin: %v", err)
	}
	other, _ := testKey(t)
	_, err := LoadPinnedKey(text, other.PublicKeyString())
	if !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "is not the trusted "+other.PublicKeyString()) {
		t.Errorf("wrong pin: %v", err)
	}
	_, err = LoadPinnedKey(mismatchedSecret(t), "")
	if !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "public half does not match") {
		t.Errorf("mismatched half: %v", err)
	}
	if _, err := LoadKey(text); err != nil {
		t.Errorf("no pin: %v", err)
	}
	// The production key is a well-formed minisign public key: 2 + 8 + 32 bytes.
	raw, err := base64.StdEncoding.DecodeString(TrustedPublicKey)
	if err != nil || len(raw) != 2+8+ed25519.PublicKeySize {
		t.Errorf("TrustedPublicKey malformed: %v %d", err, len(raw))
	}
}

// counting records every request that could change the registry.
type counting struct{ writes int64 }

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		atomic.AddInt64(&c.writes, 1)
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestPublishPinRefusesBeforeNetwork(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	c := &counting{}
	_, text := testKey(t)
	other, _ := testKey(t)
	var err error
	noPanic(t, "wrong pin", func() {
		_, err = Publish(Target{PublicKey: other.PublicKeyString(), Ref: strings.TrimPrefix(srv.URL, "http://") + "/o/r:t", Remote: []remote.Option{remote.WithTransport(c)}}, payloadFile(t), nil, text)
	})
	if !errors.Is(err, ErrNoKey) || c.writes != 0 {
		t.Fatalf("err=%v writes=%d", err, c.writes)
	}
}

func TestPublishOrder(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	_, key := testKey(t)
	pred := map[string]any{"a": "b"}

	holds := func(t *testing.T, ref string) (string, bool) {
		t.Helper()
		r, err := name.ParseReference(ref)
		if err != nil {
			t.Fatal(err)
		}
		d, err := remote.Head(r)
		if err != nil {
			return "", false
		}
		return d.Digest.String(), true
	}

	for _, c := range []struct{ sub, want string }{
		{".sig", "push signature"},
		{".att", "push attestation"},
	} {
		t.Run("a failure at "+c.sub+" leaves no tag", func(t *testing.T) {
			ref := host + "/o/fresh" + strings.TrimPrefix(c.sub, ".") + ":t"
			opts := []remote.Option{remote.WithTransport(failingTransport{func(r *http.Request) bool {
				return r.Method != http.MethodGet && r.Method != http.MethodHead && strings.Contains(r.URL.Path, c.sub)
			}})}
			_, err := Publish(Target{Ref: ref, Remote: opts}, payloadFile(t), pred, key)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if d, ok := holds(t, ref); ok {
				t.Errorf("the unsigned image is tagged: %s", d)
			}
		})
		t.Run("a failure at "+c.sub+" keeps the earlier signed tag", func(t *testing.T) {
			ref := host + "/o/keep" + strings.TrimPrefix(c.sub, ".") + ":t"
			first, err := Publish(Target{Ref: ref}, payloadFile(t), pred, key)
			if err != nil {
				t.Fatal(err)
			}
			// A second payload under the same tag.
			dir := t.TempDir()
			write(t, filepath.Join(dir, "other"), "different")
			var b bytes.Buffer
			if err := TarDir(&b, dir); err != nil {
				t.Fatal(err)
			}
			pf := filepath.Join(t.TempDir(), "p2.tar")
			write(t, pf, b.String())
			opts := []remote.Option{remote.WithTransport(failingTransport{func(r *http.Request) bool {
				return r.Method != http.MethodGet && r.Method != http.MethodHead && strings.Contains(r.URL.Path, c.sub)
			}})}
			if _, err := Publish(Target{Ref: ref, Remote: opts}, pf, pred, key); err == nil {
				t.Fatal("the failure was swallowed")
			}
			if d, _ := holds(t, ref); d != first.Digest {
				t.Errorf("tag moved from %s to %s", first.Digest, d)
			}
		})
	}

	t.Run("success tags last and everything is there", func(t *testing.T) {
		ref := host + "/o/ok:t"
		res, err := Publish(Target{Ref: ref}, payloadFile(t), pred, key)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []string{ref, res.SignatureRef, res.AttestRef} {
			if _, ok := holds(t, r); !ok {
				t.Errorf("%s is absent", r)
			}
		}
		if d, _ := holds(t, ref); d != res.Digest {
			t.Errorf("tag holds %s, published %s", d, res.Digest)
		}
	})

	t.Run("a failure of the final tag push is reported", func(t *testing.T) {
		ref := host + "/o/lasttag:t"
		opts := []remote.Option{remote.WithTransport(failingTransport{func(r *http.Request) bool {
			return r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/manifests/t")
		}})}
		var err error
		noPanic(t, "tag push failure", func() {
			_, err = Publish(Target{Ref: ref, Remote: opts}, payloadFile(t), pred, key)
		})
		if err == nil || !strings.Contains(err.Error(), "tag ") {
			t.Fatalf("want a tag error, got %v", err)
		}
		if _, ok := holds(t, ref); ok {
			t.Error("the tag exists although its push failed")
		}
	})

	t.Run("an unserialisable predicate pushes nothing", func(t *testing.T) {
		c := &counting{}
		_, err := Publish(Target{Ref: host + "/o/none:t", Remote: []remote.Option{remote.WithTransport(c)}}, payloadFile(t), map[string]any{"x": make(chan int)}, key)
		if err == nil || strings.Contains(err.Error(), "push") {
			t.Fatalf("%v", err)
		}
		if c.writes != 0 {
			t.Errorf("%d writes before the refusal", c.writes)
		}
	})

	t.Run("a missing payload is a not-exist error and pushes nothing", func(t *testing.T) {
		c := &counting{}
		var err error
		noPanic(t, "missing payload", func() {
			_, err = Publish(Target{Ref: host + "/o/none2:t", Remote: []remote.Option{remote.WithTransport(c)}}, filepath.Join(t.TempDir(), "none"), nil, key)
		})
		if !errors.Is(err, fs.ErrNotExist) || c.writes != 0 {
			t.Fatalf("err=%v writes=%d", err, c.writes)
		}
	})
}

func TestTarDirRefusesEmptyAndSymlinkRoot(t *testing.T) {
	err := TarDir(io.Discard, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "nothing to archive") {
		t.Errorf("empty dir: %v", err)
	}
	real := tree(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks")
	}
	err = TarDir(io.Discard, link)
	if err == nil || !strings.Contains(err.Error(), "nothing to archive") {
		t.Errorf("symlink root: %v", err)
	}
}

func TestTarMode(t *testing.T) {
	for _, c := range []struct {
		in   fs.FileMode
		want int64
	}{
		{0o755, 0o755},
		{0o644 | fs.ModeSetuid, 0o4644},
		{0o755 | fs.ModeSetgid, 0o2755},
		{0o777 | fs.ModeSticky | fs.ModeDir, 0o1757},
		{0o775, 0o755},
		{0o664, 0o644},
		{0o755 | fs.ModeSymlink, 0o777},
		{0o777 | fs.ModeSymlink, 0o777},
		{0o750 | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky, 0o7750},
	} {
		if got := tarMode(c.in); got != c.want {
			t.Errorf("%v: %o, want %o", c.in, got, c.want)
		}
	}
}
