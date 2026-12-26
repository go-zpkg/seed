package seed

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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

func attHost(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(registry.New())
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func attTagOf(t *testing.T, s string) name.Tag {
	t.Helper()
	tag, err := name.NewTag(s)
	if err != nil {
		t.Fatal(err)
	}
	return tag
}

// attLayers reads the layers of the .att manifest at ref: descriptor and bytes.
func attLayers(t *testing.T, ref string) ([]v1.Descriptor, [][]byte) {
	t.Helper()
	img, err := remote.Image(attTagOf(t, ref))
	if err != nil {
		t.Fatal(err)
	}
	m, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	ls, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	var bs [][]byte
	for _, l := range ls {
		rc, err := l.Compressed()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		bs = append(bs, b)
	}
	return m.Layers, bs
}

func statement(t *testing.T, env []byte) string {
	t.Helper()
	var e struct{ Payload string }
	if err := json.Unmarshal(env, &e); err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func pushAtt(t *testing.T, ref string, adds ...mutate.Addendum) {
	t.Helper()
	img, err := mutate.Append(empty.Image, adds...)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(attTagOf(t, ref), img); err != nil {
		t.Fatal(err)
	}
}

func dsse(s string) mutate.Addendum {
	return mutate.Addendum{Layer: static.NewLayer([]byte(s), types.MediaType(DSSEMediaType))}
}

func lower[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// First in the package on purpose: every publish reads the attestations, so a
// broken absent-tag answer should fail here, by name, before anything else.
func TestReadAttestationsAbsentTag(t *testing.T) {
	tag := attTagOf(t, attHost(t)+"/o/r:none")
	noPanic(t, "absent tag", func() {
		if got, err := readAttestations(tag, nil); err != nil || len(got) != 0 {
			t.Errorf("got %d layers, %v", len(got), err)
		}
	})
}

func TestPublishAppendsAttestations(t *testing.T) {
	host := attHost(t)
	_, key := testKey(t)
	f := payloadFile(t)
	pub := func(tag, pass string) Published {
		t.Helper()
		res, err := Publish(Target{Ref: host + "/o/r:" + tag}, f, map[string]any{"pass": pass}, key)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := pub("seed2", "two")
	second := pub("seed3", "three")
	if first.Digest != second.Digest || first.AttestRef != second.AttestRef {
		t.Fatalf("not one digest: %+v %+v", first, second)
	}
	pub("seed3-again", "three") // the same predicate is kept once
	pub("seed2-again", "two")   // even when it is not the last layer
	ds, bs := attLayers(t, second.AttestRef)
	if len(ds) != 2 {
		t.Fatalf("%d layers, want 2", len(ds))
	}
	for i, pass := range []string{`"pass":"two"`, `"pass":"three"`} {
		if st := statement(t, bs[i]); !strings.Contains(st, pass) {
			t.Errorf("layer %d: %s", i, st)
		}
		if string(ds[i].MediaType) != DSSEMediaType {
			t.Errorf("layer %d: media type %s", i, ds[i].MediaType)
		}
	}
}

func TestPublishKeepsForeignLayersAndAnnotations(t *testing.T) {
	host := attHost(t)
	_, key := testKey(t)
	f := payloadFile(t)
	res, err := Publish(Target{Ref: host + "/o/r:a"}, f, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	ref := host + "/o/r:" + strings.Replace(res.Digest, ":", "-", 1) + ".att"
	other := mutate.Addendum{
		Layer:       static.NewLayer([]byte("not ours"), "application/x-other"),
		Annotations: map[string]string{"predicateType": "x"},
	}
	pushAtt(t, ref, other)
	if _, err := Publish(Target{Ref: host + "/o/r:b"}, f, map[string]any{"a": "b"}, key); err != nil {
		t.Fatal(err)
	}
	ds, bs := attLayers(t, ref)
	if len(ds) != 2 || string(bs[0]) != "not ours" || ds[0].MediaType != "application/x-other" || ds[0].Annotations["predicateType"] != "x" {
		t.Fatalf("existing layer not kept: %+v %q", ds, bs)
	}
}

// An attestation manifest that cannot be read is never taken for an empty one:
// nothing is written over it and the image is not tagged.
func TestPublishRefusesUnreadableAttestations(t *testing.T) {
	_, key := testKey(t)
	f := payloadFile(t)
	for _, c := range []struct {
		name, want string
		fail       func(*http.Request) bool
	}{
		{"manifest", "read ", func(r *http.Request) bool {
			return r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, ".att")
		}},
		{"layer", ": layer sha256:", func(r *http.Request) bool {
			return r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/sha256:")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			host := attHost(t)
			first, err := Publish(Target{Ref: host + "/o/r:a"}, f, map[string]any{"n": "1"}, key)
			if err != nil {
				t.Fatal(err)
			}
			wrote := false
			opts := []remote.Option{remote.WithTransport(failingTransport{func(r *http.Request) bool {
				if r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, ".att") {
					wrote = true
				}
				return c.fail(r)
			}})}
			noPanic(t, c.name, func() {
				_, err = Publish(Target{Ref: host + "/o/r:b", Remote: opts}, f, map[string]any{"n": "2"}, key)
			})
			if err == nil || !strings.Contains(err.Error(), "push attestation") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if wrote {
				t.Error("the attestation manifest was written")
			}
			if _, err := remote.Head(attTagOf(t, host+"/o/r:b")); err == nil {
				t.Error("the image was tagged")
			}
			if ds, _ := attLayers(t, first.AttestRef); len(ds) != 1 {
				t.Errorf("%d layers", len(ds))
			}
		})
	}
}

func TestReadAttestationsRefusals(t *testing.T) {
	host := attHost(t)
	ref := func(n string) string { return host + "/o/r:" + n }
	refused := func(t *testing.T, r, want string) {
		t.Helper()
		var err error
		noPanic(t, want, func() { _, err = readAttestations(attTagOf(t, r), nil) })
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	put := func(t *testing.T, n, mediaType, body string) {
		t.Helper()
		if err := remote.Put(attTagOf(t, ref(n)), rawManifest{types.MediaType(mediaType), []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("absent", func(t *testing.T) {
		got, err := readAttestations(attTagOf(t, ref("none")), nil)
		if err != nil || got != nil {
			t.Errorf("%v %v", got, err)
		}
	})
	t.Run("an index", func(t *testing.T) {
		put(t, "index", string(types.OCIImageIndex), `{"schemaVersion":2,"mediaType":"`+string(types.OCIImageIndex)+`","manifests":[]}`)
		refused(t, ref("index"), "not an image manifest")
	})
	t.Run("not a manifest", func(t *testing.T) {
		// The in-memory registry refuses to store this, so another serves it.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/manifests/") {
				w.Header().Set("Content-Type", string(types.OCIManifestSchema1))
				io.WriteString(w, `{`)
			}
		}))
		defer srv.Close()
		refused(t, strings.TrimPrefix(srv.URL, "http://")+"/o/r:junk", "manifest: ")
	})
	t.Run("layer count", func(t *testing.T) {
		lower(t, &maxAttLayers, 2)
		pushAtt(t, ref("two"), dsse("a"), dsse("b"))
		if got, err := readAttestations(attTagOf(t, ref("two")), nil); err != nil || len(got) != 2 {
			t.Fatalf("at the bound: %v %v", got, err)
		}
		pushAtt(t, ref("three"), dsse("a"), dsse("b"), dsse("c"))
		refused(t, ref("three"), "3 layers exceeds")
	})
	t.Run("layer size", func(t *testing.T) {
		lower(t, &maxAttLayer, 4)
		pushAtt(t, ref("fit"), dsse("abcd"))
		if _, err := readAttestations(attTagOf(t, ref("fit")), nil); err != nil {
			t.Fatalf("at the bound: %v", err)
		}
		pushAtt(t, ref("big"), dsse("abcde"))
		refused(t, ref("big"), "5 bytes exceeds")
	})
	t.Run("manifest size", func(t *testing.T) {
		lower(t, &maxAttManifest, 10)
		pushAtt(t, ref("wide"), dsse("a"))
		refused(t, ref("wide"), "manifest of ")
	})
	// The library gives no image manifest it cannot open today; if it ever
	// does, that is an error and not an empty list.
	t.Run("image", func(t *testing.T) {
		pushAtt(t, ref("img"), dsse("a"))
		defer func(f func(*remote.Descriptor) (v1.Image, error)) { imageOf = f }(imageOf)
		imageOf = func(*remote.Descriptor) (v1.Image, error) { return nil, errors.New("injected image failure") }
		refused(t, ref("img"), ":img: injected image failure")
	})
	// The layer is fetched by a client of its own, whose first request may fail.
	t.Run("layer client", func(t *testing.T) {
		pushAtt(t, ref("ping"), dsse("a"))
		pings := 0
		opts := []remote.Option{remote.WithTransport(failingTransport{func(r *http.Request) bool {
			if r.URL.Path != "/v2/" {
				return false
			}
			pings++
			// The first client pings twice: https, then plain http.
			return pings > 2
		}})}
		var err error
		noPanic(t, "layer client", func() { _, err = readAttestations(attTagOf(t, ref("ping")), opts) })
		if err == nil || !strings.Contains(err.Error(), ": layer sha256:") {
			t.Errorf("got %v", err)
		}
	})
	// Other bytes of the right length: only the digest tells.
	t.Run("corrupt layer", func(t *testing.T) {
		inner := registry.New()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/sha256:") {
				io.WriteString(w, "uvwxyz")
				return
			}
			inner.ServeHTTP(w, r)
		}))
		defer srv.Close()
		bad := strings.TrimPrefix(srv.URL, "http://") + "/o/r:att"
		pushAtt(t, bad, dsse("abcdef"))
		refused(t, bad, "checksum")
	})
	// A manifest may lie about the size of a blob the registry holds.
	t.Run("understated size", func(t *testing.T) {
		pushAtt(t, ref("real"), dsse("abcdef"))
		ds, _ := attLayers(t, ref("real"))
		lie := func(n, size string) {
			put(t, n, string(types.OCIManifestSchema1), `{"schemaVersion":2,"mediaType":"`+string(types.OCIManifestSchema1)+
				`","config":{"mediaType":"application/vnd.oci.image.config.v1+json","size":1,"digest":"`+ds[0].Digest.String()+
				`"},"layers":[{"mediaType":"`+DSSEMediaType+`","size":`+size+`,"digest":"`+ds[0].Digest.String()+`"}]}`)
		}
		lie("short", "2")
		refused(t, ref("short"), "read 6 bytes, the manifest says 2")
		lower(t, &maxAttLayer, 4)
		refused(t, ref("short"), "read 5 bytes, the manifest says 2")
	})
}

type rawManifest struct {
	mt types.MediaType
	b  []byte
}

func (m rawManifest) RawManifest() ([]byte, error)        { return m.b, nil }
func (m rawManifest) MediaType() (types.MediaType, error) { return m.mt, nil }

func TestPublishAttestationBounds(t *testing.T) {
	_, key := testKey(t)
	f := payloadFile(t)

	t.Run("full", func(t *testing.T) {
		lower(t, &maxAttLayers, 2)
		host := attHost(t)
		pub := func(tag, n string) error {
			_, err := Publish(Target{Ref: host + "/o/r:" + tag}, f, map[string]any{"n": n}, key)
			return err
		}
		for _, n := range []string{"1", "2"} {
			if err := pub("t"+n, n); err != nil {
				t.Fatal(err)
			}
		}
		if err := pub("again", "1"); err != nil {
			t.Errorf("a full manifest refuses what it already holds: %v", err)
		}
		if err := pub("t3", "3"); err == nil || !strings.Contains(err.Error(), "already 2 attestations") {
			t.Errorf("got %v", err)
		}
		if _, err := remote.Head(attTagOf(t, host+"/o/r:t3")); err == nil {
			t.Error("the image was tagged")
		}
	})
	t.Run("an envelope too large to read back", func(t *testing.T) {
		lower(t, &maxAttLayer, 64)
		hits := 0
		opts := []remote.Option{remote.WithTransport(failingTransport{func(*http.Request) bool { hits++; return true }})}
		_, err := Publish(Target{Ref: "localhost:1/o/r:t", Remote: opts}, f, map[string]any{"a": "b"}, key)
		if err == nil || !strings.Contains(err.Error(), "attestation of ") || hits != 0 {
			t.Errorf("got %v after %d requests", err, hits)
		}
	})
}
