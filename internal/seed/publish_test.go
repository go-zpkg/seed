package seed

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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

func testKey(t *testing.T) (*sign.Keypair, string) {
	t.Helper()
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return kp, kp.SecretKeyFile("test")
}

func tree(t *testing.T) string {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "b"), 0o755)
	os.WriteFile(filepath.Join(d, "z"), []byte("zz"), 0o644)
	os.WriteFile(filepath.Join(d, "b", "a"), []byte("aa"), 0o755)
	return d
}

func TestTarDirDeterministic(t *testing.T) {
	d := tree(t)
	var a, b bytes.Buffer
	if err := TarDir(&a, d); err != nil {
		t.Fatal(err)
	}
	// Touch mtimes: the tar must not change.
	os.Chtimes(filepath.Join(d, "z"), testTime, testTime)
	if err := TarDir(&b, d); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("tar depends on mtime")
	}
	tr := tar.NewReader(&a)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || !h.ModTime.IsZero() && h.ModTime.Unix() != 0 {
			t.Errorf("%s: owner or time leaked: %+v", h.Name, h)
		}
		names = append(names, h.Name)
	}
	if strings.Join(names, ",") != "b/,b/a,z" {
		t.Errorf("order %v", names)
	}
}

func TestTarDirRefusesSpecial(t *testing.T) {
	d := t.TempDir()
	// A socket is neither file, dir nor link.
	if err := mkSocket(filepath.Join(d, "s")); err != nil {
		t.Skip("no unix sockets")
	}
	if err := TarDir(io.Discard, d); err == nil {
		t.Error("special file archived")
	}
}

func TestLoadKeyFailsClosed(t *testing.T) {
	for _, k := range []string{"", "  \n", "not a key"} {
		noPanic(t, "load key "+k, func() {
			if _, err := LoadKey(k); !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "sign:") {
				t.Errorf("%q: %v", k, err)
			}
		})
	}
	if _, key := testKey(t); key == "" {
		t.Fatal("no key")
	}
	_, key := testKey(t)
	if _, err := LoadKey(key); err != nil {
		t.Fatal(err)
	}
}

func TestPublishWithoutKeyTouchesNothing(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt64(&hits, 1) }))
	defer srv.Close()
	f := filepath.Join(t.TempDir(), "p.tar")
	os.WriteFile(f, []byte("x"), 0o644)
	var err error
	noPanic(t, "publish without a key", func() {
		_, err = Publish(Target{Ref: strings.TrimPrefix(srv.URL, "http://") + "/o/r:t"}, f, nil, "")
	})
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("got %v", err)
	}
	if atomic.LoadInt64(&hits) != 0 {
		t.Errorf("%d requests made without a key", hits)
	}
}

func TestPublishRoundTrip(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	kp, key := testKey(t)
	var tarb bytes.Buffer
	if err := TarDir(&tarb, tree(t)); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "p.tar")
	os.WriteFile(f, tarb.Bytes(), 0o644)
	pred, err := Predicate(goodInputs())
	if err != nil {
		t.Fatal(err)
	}
	res, err := Publish(Target{Ref: host + "/go-zpkg/seed0:test", Source: "https://github.com/go-zpkg/seed"}, f, pred, key)
	if err != nil {
		t.Fatal(err)
	}
	// The signature artifact: payload names the image digest, annotation verifies.
	sigRef, _ := name.ParseReference(res.SignatureRef)
	sigImg, err := remote.Image(sigRef)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := sigImg.Manifest()
	if len(m.Layers) != 1 {
		t.Fatalf("layers %d", len(m.Layers))
	}
	layers, _ := sigImg.Layers()
	rc, _ := layers[0].Uncompressed()
	payload, _ := io.ReadAll(rc)
	if !strings.Contains(string(payload), res.Digest) {
		t.Errorf("signed payload does not name %s", res.Digest)
	}
	if err := sign.VerifyBlob(payload, m.Layers[0].Annotations[CosignSigAnnotation], kp.Public); err != nil {
		t.Errorf("signature: %v", err)
	}
	// The attestation: DSSE over PAE, statement subject is the image digest.
	attRef, _ := name.ParseReference(res.AttestRef)
	attImg, err := remote.Image(attRef)
	if err != nil {
		t.Fatal(err)
	}
	al, _ := attImg.Layers()
	rc, _ = al[0].Uncompressed()
	envb, _ := io.ReadAll(rc)
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(envb, &env); err != nil {
		t.Fatal(err)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := sign.VerifyBlob(PAE(env.PayloadType, body), env.Signatures[0].Sig, kp.Public); err != nil {
		t.Errorf("dsse: %v", err)
	}
	if !strings.Contains(string(body), strings.TrimPrefix(res.Digest, "sha256:")) || !strings.Contains(string(body), SLSAPredicateType) {
		t.Errorf("statement: %s", body)
	}
	// A second publish of the same bytes gives the same image digest.
	res2, err := Publish(Target{Ref: host + "/go-zpkg/seed0:again", Source: "https://github.com/go-zpkg/seed"}, f, pred, key)
	if err != nil || res2.Digest != res.Digest {
		t.Errorf("not reproducible: %v %v", res2, err)
	}
}

func TestPublishRefusesUntaggedRef(t *testing.T) {
	_, key := testKey(t)
	f := filepath.Join(t.TempDir(), "p.tar")
	os.WriteFile(f, []byte("x"), 0o644)
	if _, err := Publish(Target{Ref: "localhost:1/o/r@sha256:" + strings.Repeat("a", 64)}, f, nil, key); err == nil {
		t.Error("digest ref accepted for a push")
	}
}

func TestDefaultAuth(t *testing.T) {
	if got := DefaultAuth(func(string) string { return "" }); got != nil {
		t.Error("auth without credentials")
	}
	env := map[string]string{"OCI_USERNAME": "u", "OCI_PASSWORD": "p"}
	if got := DefaultAuth(func(k string) string { return env[k] }); len(got) != 1 {
		t.Error("no auth option with credentials")
	}
}
