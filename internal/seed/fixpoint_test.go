package seed

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
)

// selfStatement signs a statement about repo@subject built from base.
func selfStatement(t *testing.T, kp *sign.Keypair, repo, subject, base string) []byte {
	t.Helper()
	env, err := Envelope(kp, repo, v1.Hash{Algorithm: "sha256", Hex: subject}, map[string]any{
		"buildDefinition": map[string]any{
			"externalParameters":   map[string]any{"pass": "seed3"},
			"resolvedDependencies": []any{map[string]any{"name": "base-image", "digest": map[string]any{"sha256": base}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// signed wraps a hand-written body in a DSSE envelope signed by kp.
func signed(kp *sign.Keypair, typ, body string) []byte {
	b, _ := json.Marshal(map[string]any{"payloadType": typ, "payload": []byte(body),
		"signatures": []any{map[string]any{"sig": kp.SignBlob(PAE(typ, []byte(body)))}}})
	return b
}

func TestCheckFixedPoint(t *testing.T) {
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	host := regHost(t, nil)
	hexd, parent := strings.Repeat("a", 64), strings.Repeat("b", 64)
	digest := "sha256:" + hexd
	push := func(t *testing.T, repo string, adds ...mutate.Addendum) string {
		t.Helper()
		r, err := name.NewRepository(host + "/" + repo)
		if err != nil {
			t.Fatal(err)
		}
		img, err := mutate.Append(empty.Image, adds...)
		if err != nil {
			t.Fatal(err)
		}
		if err := remote.Write(r.Tag("sha256-"+hexd+".att"), img); err != nil {
			t.Fatal(err)
		}
		return r.Name() + ":t"
	}
	repo := func(n string) string { return host + "/" + n }
	pin := kp.PublicKeyString()

	// The evidence is found among statements that are not evidence.
	ref := push(t, "o/ok",
		dsse(string(selfStatement(t, kp, repo("o/ok"), hexd, parent))),
		dsse(string(selfStatement(t, kp, repo("o/ok"), hexd, hexd))))
	pass, err := CheckFixedPoint(ref, pin, digest, nil)
	if err != nil || pass != "seed3" {
		t.Fatalf("pass %q, %v", pass, err)
	}

	for _, c := range []struct {
		n, want string
		env     []byte
	}{
		{"parent", "was not built from this image", selfStatement(t, kp, repo("o/parent"), hexd, parent)},
		{"wrongkey", "no signature verifies", selfStatement(t, other, repo("o/wrongkey"), hexd, hexd)},
		{"subject", "subject is not", selfStatement(t, kp, repo("o/subject"), parent, hexd)},
		{"elsewhere", "subject is not", selfStatement(t, kp, repo("o/ok"), hexd, hexd)},
		// The repository is named after the case, so a want must not be a word
		// that the name alone would satisfy.
		{"notjson", "envelope: ", []byte("not json")},
		{"type", "payload type", signed(kp, "text/plain", "{}")},
		{"statement", "statement:", signed(kp, InTotoPayloadType, "[]")},
		{"predicate", "predicate type", signed(kp, InTotoPayloadType, `{"predicateType":"x"}`)},
		{"base64", "payload:", []byte(`{"payloadType":"` + InTotoPayloadType + `","payload":"!"}`)},
	} {
		ref := push(t, "o/"+c.n, dsse(string(c.env)))
		_, err := CheckFixedPoint(ref, pin, digest, nil)
		if !errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.n, err, c.want)
		}
	}

	if _, err := CheckFixedPoint(repo("o/none")+":t", pin, digest, nil); !errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), "no attestation") {
		t.Errorf("no attestation: %v", err)
	}
	// A layer that is not a DSSE envelope is no evidence.
	media := push(t, "o/media", mutate.Addendum{Layer: static.NewLayer(selfStatement(t, kp, repo("o/media"), hexd, hexd), "text/plain")})
	if _, err := CheckFixedPoint(media, pin, digest, nil); !errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), "media type") {
		t.Errorf("media type: %v", err)
	}

	// A bad reference or key is refused as such, before the registry is asked.
	for _, c := range [][2]string{{"::", pin}, {ref, "nonsense"}} {
		_, _, want := parseTrusted(c[0], c[1])
		if _, err := CheckFixedPoint(c[0], c[1], digest, nil); want == nil || err == nil || err.Error() != want.Error() {
			t.Errorf("%v: %v, want %v", c, err, want)
		}
	}
	for _, c := range [][2]string{
		{"nonsense", `digest "nonsense": cannot parse hash`},
		{"sha512:" + strings.Repeat("a", 128), "only sha256 is supported"},
	} {
		_, err := CheckFixedPoint(ref, pin, c[0], nil)
		if err == nil || errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("%s: %v, want %q", c[0], err, c[1])
		}
	}
	// A registry that cannot answer is an error, not an answer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, err = CheckFixedPoint(strings.TrimPrefix(srv.URL, "http://")+"/o/r:t", pin, digest, nil)
	if err == nil || errors.Is(err, ErrNotFixedPoint) {
		t.Errorf("unreadable registry: %v", err)
	}
}

func TestPublishNoReplace(t *testing.T) {
	host := regHost(t, nil)
	_, key := testKey(t)
	ref := host + "/o/r:lb-1"
	one := flatTar(t, [][2]string{{"a", "1"}})
	first, err := Publish(Target{Ref: ref, NoReplace: true}, one, nil, key)
	if err != nil {
		t.Fatalf("first publish: %v", err)
	}
	again, err := Publish(Target{Ref: ref, NoReplace: true}, one, nil, key)
	if err != nil || again.Digest != first.Digest {
		t.Fatalf("identical publish: %v %v", again.Digest, err)
	}
	_, err = Publish(Target{Ref: ref, NoReplace: true}, flatTar(t, [][2]string{{"a", "2"}}), nil, key)
	if !errors.Is(err, ErrTagDiffers) {
		t.Fatalf("different publish: %v", err)
	}
	tag, _ := name.NewTag(ref)
	d, err := remote.Head(tag)
	if err != nil || d.Digest.String() != first.Digest {
		t.Errorf("tag moved: %v %v", d, err)
	}
}

// When the registry cannot say what the tag names, nothing is pushed.
func TestPublishNoReplaceFailsClosed(t *testing.T) {
	writes := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead && r.Method != http.MethodGet {
			writes++
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, key := testKey(t)
	_, err := Publish(Target{Ref: strings.TrimPrefix(srv.URL, "http://") + "/o/r:t", NoReplace: true}, flatTar(t, [][2]string{{"a", "1"}}), nil, key)
	if err == nil || errors.Is(err, ErrTagDiffers) || !strings.Contains(err.Error(), "resolve ") {
		t.Fatalf("want the resolve error, got %v", err)
	}
	if writes != 0 {
		t.Errorf("%d writes after an unreadable tag state", writes)
	}
}
