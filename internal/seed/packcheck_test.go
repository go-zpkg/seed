package seed

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// arched is one entry of an index: a layer body for an architecture. An empty
// arch writes an entry without a platform, an empty body an image without layer.
type arched struct{ arch, body string }

func serveArtifact(t *testing.T, repo, tag string, entries ...arched) {
	t.Helper()
	idx := v1.ImageIndex(empty.Index)
	for _, e := range entries {
		img := v1.Image(empty.Image)
		if e.body != "" {
			var err error
			if img, err = mutate.AppendLayers(img, static.NewLayer([]byte(e.body), types.OCILayer)); err != nil {
				t.Fatal(err)
			}
		}
		var d v1.Descriptor
		if e.arch != "" {
			d.Platform = &v1.Platform{OS: "linux", Architecture: e.arch}
		}
		idx = mutate.AppendManifests(idx, mutate.IndexAddendum{Add: img, Descriptor: d})
	}
	ref, err := name.NewTag(repo + ":" + tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(ref, idx); err != nil {
		t.Fatal(err)
	}
}

func digestOf(s string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(s))) }

func TestCheckPublished(t *testing.T) {
	defer answers(t)
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	reg := "oci://" + host + "/o/packs"
	const x86, arm = "linux/x86-64", "linux/aarch64"
	put := func(project, tag string, es ...arched) {
		t.Helper()
		serveArtifact(t, host+"/o/packs/"+project, tag, es...)
	}
	put("plain", "1.0", arched{"amd64", "mine"})
	put("both", "1.0-habc", arched{"", "mine"}, arched{"arm64", "arm"}, arched{"amd64", "mine"})
	put("again", "1.0-hold", arched{"amd64", "old"})
	put("again", "1.0-hznew", arched{"amd64", "mine"})
	put("swapped", "1.0-habc", arched{"amd64", "swapped"})
	put("first", "1.0", arched{"amd64", "other"}, arched{"amd64", "mine"})
	put("otherversion", "1.0.1-habc", arched{"amd64", "mine"})
	put("otherarch", "1.0", arched{"arm64", "mine"})
	put("nolayer", "1.0", arched{"amd64", ""})

	pack := func(project string) PackFile {
		return PackFile{Project: project, Version: "1.0", Digest: digestOf("mine")}
	}
	for _, project := range []string{"plain", "both", "again"} {
		if err := CheckPublished(reg, x86, pack(project)); err != nil {
			t.Errorf("%s: %v", project, err)
		}
	}
	if err := CheckPublished(reg, arm, PackFile{Project: "both", Version: "1.0", Digest: digestOf("arm")}); err != nil {
		t.Errorf("aarch64: %v", err)
	}
	for _, project := range []string{"swapped", "first", "otherversion", "otherarch", "nolayer"} {
		if err := CheckPublished(reg, x86, pack(project)); err == nil || !strings.Contains(err.Error(), "serves no 1.0 linux/x86-64") {
			t.Errorf("%s: err = %v", project, err)
		}
	}
	// What is served instead is named.
	if err := CheckPublished(reg, x86, pack("swapped")); err == nil || !strings.Contains(err.Error(), digestOf("swapped")) {
		t.Errorf("swapped: err = %v", err)
	}
	if err := CheckPublished(reg, x86, pack("absent")); err == nil || !strings.Contains(err.Error(), "list the tags") {
		t.Errorf("absent project: err = %v", err)
	}
	if err := CheckPublished(reg, "darwin/x86-64", pack("plain")); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Errorf("unknown platform: err = %v", err)
	}
	// A malformed path is refused as such, before any registry is asked.
	if err := CheckPublished("oci://"+host+"/UPPER", x86, pack("plain")); err == nil || strings.Contains(err.Error(), "list the tags") {
		t.Errorf("malformed registry path: err = %v", err)
	}
}

// ghcrLike is a registry that, as ghcr.io does, lists tags in the order given
// and answers MANIFEST_UNKNOWN when the request does not accept the media type
// the tag holds. registry.New sorts the tags and ignores Accept.
func ghcrLike(tags ...string) http.Handler {
	inner := registry.New()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/tags/list") {
			fmt.Fprintf(w, `{"name":"p","tags":["%s"]}`, strings.Join(tags, `","`))
			return
		}
		if r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/manifests/") {
			inner.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		inner.ServeHTTP(rec, r)
		typ := rec.Header().Get("Content-Type")
		if rec.Code == http.StatusOK && !strings.Contains(strings.Join(r.Header.Values("Accept"), ","), typ) {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"errors":[{"code":"MANIFEST_UNKNOWN","message":"OCI manifest found, but Accept header does not support OCI manifests"}]}`)
			return
		}
		w.Header().Set("Content-Type", typ)
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	})
}

// zpkb pushes the platform's own tag before the index, so it is listed first.
// Run 52135377415 stopped on it after the first artifact was published.
func TestCheckPublishedSkipsPlatformTags(t *testing.T) {
	const index, platform = "1.0-habc", "1.0-habc--linux-x86-64"
	start := func(tags ...string) string {
		srv := httptest.NewServer(ghcrLike(tags...))
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "http://")
	}
	pushImage := func(host string) {
		t.Helper()
		img, err := mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1), static.NewLayer([]byte("mine"), types.OCILayer))
		if err != nil {
			t.Fatal(err)
		}
		ref, err := name.NewTag(host + "/o/p:" + platform)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(ref, img); err != nil {
			t.Fatal(err)
		}
	}
	pack := PackFile{Project: "p", Version: "1.0", Digest: digestOf("mine")}

	host := start(platform, index)
	pushImage(host)
	serveArtifact(t, host+"/o/p", index, arched{"amd64", "mine"})
	if err := CheckPublished("oci://"+host+"/o", "linux/x86-64", pack); err != nil {
		t.Errorf("platform tag listed before the index: %v", err)
	}

	// The platform tag alone is not enough: no installer resolves it.
	host = start(platform)
	pushImage(host)
	if err := CheckPublished("oci://"+host+"/o", "linux/x86-64", pack); err == nil || !strings.Contains(err.Error(), "serves no 1.0 linux/x86-64") {
		t.Errorf("platform tag without an index: err = %v", err)
	}
}

// A registry that answers badly is an error, never an artifact found.
func TestCheckPublishedRegistryFailures(t *testing.T) {
	img := func() string {
		b, err := mutate.ConfigMediaType(empty.Image, types.OCIConfigJSON).RawManifest()
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}()
	child := "not a manifest"
	index := func(d string) string {
		return `{"schemaVersion":2,"mediaType":"` + string(types.OCIImageIndex) + `","manifests":[{"mediaType":"` +
			string(types.OCIManifestSchema1) + `","size":14,"digest":"` + d + `","platform":{"os":"linux","architecture":"amd64"}}]}`
	}
	cases := map[string]struct{ typ, body string }{
		"an image, not an index": {string(types.OCIManifestSchema1), img},
		"no JSON":                {string(types.OCIImageIndex), "{"},
		"child absent":           {string(types.OCIImageIndex), index(digestOf("absent"))},
		"child no JSON":          {string(types.OCIImageIndex), index(digestOf(child))},
	}
	for what, c := range cases {
		t.Run(what, func(t *testing.T) {
			defer answers(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/v2/":
				case strings.HasSuffix(r.URL.Path, "/tags/list"):
					fmt.Fprint(w, `{"name":"o/p","tags":["1.0"]}`)
				case strings.HasSuffix(r.URL.Path, "/manifests/1.0"):
					w.Header().Set("Content-Type", c.typ)
					fmt.Fprint(w, c.body)
				case strings.HasSuffix(r.URL.Path, "/manifests/"+digestOf(child)):
					w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
					fmt.Fprint(w, child)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			err := CheckPublished("oci://"+strings.TrimPrefix(srv.URL, "http://")+"/o", "linux/x86-64", PackFile{Project: "p", Version: "1.0", Digest: digestOf("mine")})
			if err == nil || strings.Contains(err.Error(), "serves no") {
				t.Fatalf("err = %v, want the registry's failure", err)
			}
		})
	}
}
