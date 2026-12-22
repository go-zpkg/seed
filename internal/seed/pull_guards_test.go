package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// failing is a registry in front of which one GET path suffix can be made to
// answer 500, once the fixture has been published.
type failing struct {
	suffix atomic.Value // string
	hits   int64
	garble bool // answer 200 with a body that is not the blob, instead of 500
	cut    bool // promise a long body, send one byte and hang up: the failure comes mid-stream
}

func (f *failing) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&f.hits, 1)
		if s, _ := f.suffix.Load().(string); s != "" && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, s) {
			if f.cut {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				body := rec.Body.Bytes()
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.Write(body[:len(body)/2])
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			}
			if f.garble {
				io.WriteString(w, "garbage")
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// pushSigned pushes img at ref and a signature beside it, shaped by sigMT and
// withAnnotation, all validly signed by kp.
func pushSigned(t *testing.T, ref string, img v1.Image, kp *sign.Keypair, sigMT string, withAnnotation bool) {
	t.Helper()
	tag, err := name.NewTag(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img); err != nil {
		t.Fatal(err)
	}
	dg, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	payload, err := sign.SimpleSigningPayload(tag.Context().Name(), dg.String())
	if err != nil {
		t.Fatal(err)
	}
	add := mutate.Addendum{Layer: static.NewLayer(payload, types.MediaType(sigMT))}
	if withAnnotation {
		add.Annotations = map[string]string{CosignSigAnnotation: kp.SignPayload(payload)}
	}
	sigImg, err := mutate.Append(empty.Image, add)
	if err != nil {
		t.Fatal(err)
	}
	sigTag := tag.Context().Tag(strings.Replace(dg.String(), ":", "-", 1) + ".sig")
	if err := remote.Write(sigTag, sigImg); err != nil {
		t.Fatal(err)
	}
}

func blobOf(t *testing.T, ref string, layer bool) string {
	t.Helper()
	img, err := remote.Image(mustTag(t, ref))
	if err != nil {
		t.Fatal(err)
	}
	m, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	if layer {
		return "/blobs/" + m.Layers[0].Digest.String()
	}
	return "/blobs/" + m.Config.Digest.String()
}

func mustTag(t *testing.T, ref string) name.Tag {
	t.Helper()
	tag, err := name.NewTag(ref)
	if err != nil {
		t.Fatal(err)
	}
	return tag
}

func oneLayer(t *testing.T, mt string) v1.Image {
	t.Helper()
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer([]byte("x"), types.MediaType(mt)))
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// Each reason a pull is refused is told apart by its own message: a guard whose
// refusal is only "some error" is a guard nothing holds.
func TestPullMirrorEachGuardSpeaks(t *testing.T) {
	kp, key := testKey(t)
	good := [][2]string{{"a.tar", "AAA"}}

	t.Run("empty pin", func(t *testing.T) {
		_, err := PullMirror("127.0.0.1:1/o/r:t", "", filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), "no trusted public key") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("reference does not parse", func(t *testing.T) {
		_, err := PullMirror("::bad::", kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), `reference "::bad::"`) || strings.Contains(err.Error(), "must carry a tag") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("digest reference", func(t *testing.T) {
		_, err := PullMirror("127.0.0.1:1/o/r@sha256:"+strings.Repeat("a", 64), kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), "must carry a tag") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("directory cannot be read", func(t *testing.T) {
		var hits int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt64(&hits, 1) }))
		defer srv.Close()
		f := filepath.Join(t.TempDir(), "f")
		os.WriteFile(f, []byte("x"), 0o644)
		_, err := PullMirror(strings.TrimPrefix(srv.URL, "http://")+"/o/r:t", kp.PublicKeyString(), filepath.Join(f, "sub"), nil)
		if err == nil {
			t.Fatal("accepted")
		}
		if hits != 0 {
			t.Errorf("%d requests before the directory was judged", hits)
		}
	})
	t.Run("directory cannot be created", func(t *testing.T) {
		host := regHost(t, nil)
		ref := host + "/o/r:t"
		publishTar(t, ref, flatTar(t, good), key)
		ro := t.TempDir()
		if err := os.Chmod(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(ro, 0o700)
		_, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(ro, "m"), nil)
		if err == nil || strings.Contains(err.Error(), "@sha256:") || !strings.Contains(err.Error(), "mkdir") {
			t.Errorf("want the mkdir error itself, got %v", err)
		}
	})
	t.Run("image cannot be fetched by digest", func(t *testing.T) {
		var f failing
		host := regHost(t, f.wrap)
		ref := host + "/o/r:t"
		pub := publishTar(t, ref, flatTar(t, good), key)
		f.suffix.Store("/manifests/" + pub.Digest)
		dir := filepath.Join(t.TempDir(), "m")
		_, err := PullMirror(ref, kp.PublicKeyString(), dir, nil)
		if err == nil || !strings.Contains(err.Error(), "fetch ") {
			t.Errorf("got %v", err)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error("directory created")
		}
	})
	t.Run("payload layer cannot be opened", func(t *testing.T) {
		var f failing
		host := regHost(t, f.wrap)
		ref := host + "/o/r:t"
		publishTar(t, ref, flatTar(t, good), key)
		f.suffix.Store(blobOf(t, ref, true))
		dir := filepath.Join(t.TempDir(), "m")
		_, err := PullMirror(ref, kp.PublicKeyString(), dir, nil)
		if err == nil || !strings.Contains(err.Error(), "@sha256:") || strings.Contains(err.Error(), "layers:") {
			t.Errorf("got %v", err)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Error("directory created before the layer could be read")
		}
	})
	t.Run("payload is not one tar layer", func(t *testing.T) {
		for _, img := range []v1.Image{oneLayer(t, "text/plain"), mustAppend(t, oneLayer(t, PayloadMediaType), PayloadMediaType)} {
			host := regHost(t, nil)
			ref := host + "/o/r:t"
			pushSigned(t, ref, img, kp, SimpleSigningMediaType, true)
			dir := filepath.Join(t.TempDir(), "m")
			_, err := PullMirror(ref, kp.PublicKeyString(), dir, nil)
			if err == nil || !strings.Contains(err.Error(), "want exactly one "+PayloadMediaType) {
				t.Errorf("got %v", err)
			}
			if _, err := os.Stat(dir); err == nil {
				t.Error("directory created")
			}
		}
	})
	t.Run("signature image shape", func(t *testing.T) {
		for _, c := range []struct {
			mt   string
			ann  bool
			want string
		}{
			{"text/plain", true, "want exactly one " + SimpleSigningMediaType},
			{SimpleSigningMediaType, false, "no " + CosignSigAnnotation},
		} {
			host := regHost(t, nil)
			ref := host + "/o/r:t"
			layer, err := tarLayer(flatTar(t, good))
			if err != nil {
				t.Fatal(err)
			}
			img, err := mutate.AppendLayers(empty.Image, layer)
			if err != nil {
				t.Fatal(err)
			}
			pushSigned(t, ref, img, kp, c.mt, c.ann)
			_, err = PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s/%v: got %v", c.mt, c.ann, err)
			}
		}
	})
	t.Run("signature layer cannot be opened", func(t *testing.T) {
		var f failing
		host := regHost(t, f.wrap)
		ref := host + "/o/r:t"
		pub := publishTar(t, ref, flatTar(t, good), key)
		f.suffix.Store(blobOf(t, pub.SignatureRef, true))
		_, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), ".sig") || strings.Contains(err.Error(), "does not verify") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("signature image cannot be fetched", func(t *testing.T) {
		var f failing
		host := regHost(t, f.wrap)
		ref := host + "/o/r:t"
		pub := publishTar(t, ref, flatTar(t, good), key)
		f.suffix.Store("/manifests/" + pub.SignatureRef[strings.LastIndex(pub.SignatureRef, ":")+1:])
		_, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), ".sig") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("signature payload cut short", func(t *testing.T) {
		// The connection drops while the signature is being read: the short
		// payload must not be handed to the verifier.
		f := failing{cut: true}
		host := regHost(t, f.wrap)
		ref := host + "/o/r:t"
		pub := publishTar(t, ref, flatTar(t, good), key)
		f.suffix.Store(blobOf(t, pub.SignatureRef, true))
		_, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), ".sig") || strings.Contains(err.Error(), "does not verify") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("signature payload unreadable", func(t *testing.T) {
		// The signature layer arrives corrupted: reading it must fail on its
		// digest, not be taken for a short payload.
		f := failing{garble: true}
		host := regHost(t, f.wrap)
		ref := host + "/o/r:t"
		pub := publishTar(t, ref, flatTar(t, good), key)
		f.suffix.Store(blobOf(t, pub.SignatureRef, true))
		_, err := PullMirror(ref, kp.PublicKeyString(), filepath.Join(t.TempDir(), "m"), nil)
		if err == nil || !strings.Contains(err.Error(), ".sig") || strings.Contains(err.Error(), "does not verify") {
			t.Errorf("got %v", err)
		}
	})
}

func mustAppend(t *testing.T, img v1.Image, mt string) v1.Image {
	t.Helper()
	out, err := mutate.AppendLayers(img, static.NewLayer([]byte("y"), types.MediaType(mt)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A write that fails halfway must fail the extraction itself, not be left for
// the next tar header to trip over.
func TestExtractFlatWriteErrors(t *testing.T) {
	t.Run("directory missing", func(t *testing.T) {
		err := extractFlat(bytes.NewReader(mustRead(t, flatTar(t, [][2]string{{"a", "1"}}))), filepath.Join(t.TempDir(), "gone"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("truncated entry", func(t *testing.T) {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o644, Size: 10, Typeflag: tar.TypeReg})
		tw.Write([]byte("abc"))
		err := extractFlat(bytes.NewReader(b.Bytes()), t.TempDir())
		if !errors.Is(err, io.ErrUnexpectedEOF) || strings.HasPrefix(err.Error(), "tar:") {
			t.Errorf("want the copy error itself, got %v", err)
		}
	})
}
