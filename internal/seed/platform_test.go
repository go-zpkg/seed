package seed

import (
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
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

func TestPublishPlatform(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	_, key := testKey(t)
	f := filepath.Join(t.TempDir(), "p.tar")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	digests := map[string]bool{}
	for _, c := range []struct{ tag, platform, os, arch string }{
		{"none", "", "", ""},
		{"arm", "linux/arm64", "linux", "arm64"},
		{"amd", "linux/amd64", "linux", "amd64"},
	} {
		res, err := Publish(Target{Ref: host + "/o/r:" + c.tag, Platform: c.platform}, f, nil, key)
		if err != nil {
			t.Fatalf("%s: %v", c.tag, err)
		}
		digests[res.Digest] = true
		ref, err := name.ParseReference(host + "/o/r:" + c.tag)
		if err != nil {
			t.Fatal(err)
		}
		img, err := remote.Image(ref)
		if err != nil {
			t.Fatal(err)
		}
		cf, err := img.ConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		if cf.OS != c.os || cf.Architecture != c.arch {
			t.Errorf("%s: platform %q/%q, want %q/%q", c.tag, cf.OS, cf.Architecture, c.os, c.arch)
		}
		if len(cf.RootFS.DiffIDs) != 1 {
			t.Errorf("%s: the layer is gone from the config: %v", c.tag, cf.RootFS.DiffIDs)
		}
		m, err := img.Manifest()
		if err != nil {
			t.Fatal(err)
		}
		if m.Config.MediaType != "application/vnd.oci.image.config.v1+json" {
			t.Errorf("%s: config media type %s", c.tag, m.Config.MediaType)
		}
	}
	if len(digests) != 3 {
		t.Errorf("platforms do not each give their own digest: %v", digests)
	}
}

func TestPublishPlatformRefusedBeforeNetwork(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { atomic.AddInt64(&hits, 1) }))
	defer srv.Close()
	_, key := testKey(t)
	for _, p := range []string{"linux", "linux/", "arm64", "darwin/arm64", "linux/arm64/v8", "linux/aarch64"} {
		tg := Target{Ref: strings.TrimPrefix(srv.URL, "http://") + "/o/r:t", Platform: p, NoOverwrite: true}
		if _, err := Publish(tg, "does-not-exist", nil, key); !errors.Is(err, ErrPlatform) {
			t.Errorf("%q: %v", p, err)
		}
	}
	if n := atomic.LoadInt64(&hits); n != 0 {
		t.Errorf("%d requests made for a refused platform", n)
	}
}

// An empty platform must hand back the very image it was given: rewriting the
// config, even to the same values, is work and a chance to move the digest of
// every name already published.
func TestWithPlatformEmptyIsIdentity(t *testing.T) {
	if withPlatform(empty.Image, "") != empty.Image {
		t.Fatal("an empty platform rebuilt the image")
	}
}
