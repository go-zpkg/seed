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

// lbc is the live-bootstrap commit of the test tags and statements.
var lbc = strings.Repeat("c", 40)

// selfStatement signs a statement about repo@subject built from base.
func selfStatement(t *testing.T, kp *sign.Keypair, repo, subject, base string) []byte {
	t.Helper()
	return passStatement(t, kp, repo, subject, "seed3", lbc, base)
}

// passStatement signs a statement of the pass of commit about repo@subject, with
// one base-image entry per base.
func passStatement(t *testing.T, kp *sign.Keypair, repo, subject, pass, commit string, bases ...string) []byte {
	t.Helper()
	return builtStatement(t, kp, repo, subject, pass, commit, BuildType, mainBuilder, bases...)
}

// mainBuilder is the builder.id of a run of the publishing workflow.
const mainBuilder = "go-zpkg/seed/.github/workflows/seed2.yml@refs/heads/main"

// builtStatement is passStatement with the build type and builder to claim.
func builtStatement(t *testing.T, kp *sign.Keypair, repo, subject, pass, commit, buildType, builder string, bases ...string) []byte {
	t.Helper()
	params := map[string]any{"pass": pass, "liveBootstrapCommit": commit}
	return paramStatement(t, kp, repo, subject, params, buildType, builder, bases...)
}

// paramStatement is builtStatement with every external parameter to claim.
func paramStatement(t *testing.T, kp *sign.Keypair, repo, subject string, params map[string]any, buildType, builder string, bases ...string) []byte {
	t.Helper()
	deps := []any{map[string]any{"name": "distfiles", "digest": map[string]any{"sha256": subject}}}
	for _, b := range bases {
		deps = append(deps, map[string]any{"name": "base-image", "digest": map[string]any{"sha256": b}})
	}
	env, err := Envelope(kp, repo, v1.Hash{Algorithm: "sha256", Hex: subject}, map[string]any{
		"buildDefinition": map[string]any{
			"buildType":            buildType,
			"externalParameters":   params,
			"resolvedDependencies": deps,
		},
		"runDetails": map[string]any{"builder": map[string]any{"id": builder}},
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
	tag := "lb-" + lbc + "-seed2"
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
		return r.Name() + ":" + tag
	}
	repo := func(n string) string { return host + "/" + n }
	pin := kp.PublicKeyString()

	// The publisher's own parameters are all known.
	all := push(t, "o/params", dsse(string(paramStatement(t, kp, repo("o/params"), hexd, map[string]any{
		"pass": "seed3", "liveBootstrapCommit": lbc, "cores": "4", "command": "make",
	}, BuildType, builderPrefix+"a-b_C.2.yml@refs/heads/main", hexd))))
	if pass, err := CheckFixedPoint(all, pin, digest, "seed3", nil); err != nil || pass != "seed3" {
		t.Fatalf("all parameters: pass %q, %v", pass, err)
	}
	extra := func(n string) []byte {
		return paramStatement(t, kp, repo("o/"+n), hexd, map[string]any{
			"pass": "seed3", "liveBootstrapCommit": lbc, "zz": 1, "Pass": "seed2",
		}, BuildType, mainBuilder, hexd)
	}
	named := func(n, workflow string) []byte {
		return builtStatement(t, kp, repo("o/"+n), hexd, "seed3", lbc, BuildType, builderPrefix+workflow+"@refs/heads/main", hexd)
	}

	// The evidence is found among statements that are not evidence.
	ref := push(t, "o/ok",
		dsse(string(selfStatement(t, kp, repo("o/ok"), hexd, parent))),
		dsse(string(selfStatement(t, kp, repo("o/ok"), hexd, hexd))))
	pass, err := CheckFixedPoint(ref, pin, digest, "seed3", nil)
	if err != nil || pass != "seed3" {
		t.Fatalf("pass %q, %v", pass, err)
	}
	// The tag's end is free: a revision after the pass changes nothing.
	if pass, err := CheckFixedPoint(ref+"-r2", pin, digest, "seed3", nil); err != nil || pass != "seed3" {
		t.Fatalf("revised tag: pass %q, %v", pass, err)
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
		{"otherpass", `made by pass "pass3", not "seed3"`, passStatement(t, kp, repo("o/otherpass"), hexd, "pass3", lbc, hexd)},
		{"nopass", `made by pass "", not "seed3"`, passStatement(t, kp, repo("o/nopass"), hexd, "", lbc, hexd)},
		{"commit", "live-bootstrap commit", passStatement(t, kp, repo("o/commit"), hexd, "seed3", strings.Repeat("d", 40), hexd)},
		{"twobases", "2 base-image entries", passStatement(t, kp, repo("o/twobases"), hexd, "seed3", lbc, parent, hexd)},
		{"nobase", "0 base-image entries", passStatement(t, kp, repo("o/nobase"), hexd, "seed3", lbc)},
		{"recipe", `build type "other"`, builtStatement(t, kp, repo("o/recipe"), hexd, "seed3", lbc, "other", mainBuilder, hexd)},
		{"fork", "is not a workflow of", builtStatement(t, kp, repo("o/fork"), hexd, "seed3", lbc, BuildType, "other/seed/.github/workflows/seed2.yml@refs/heads/main", hexd)},
		{"branch", "is not a workflow of", builtStatement(t, kp, repo("o/branch"), hexd, "seed3", lbc, BuildType, builderPrefix+"seed2.yml@refs/heads/x", hexd)},
		{"atbranch", "is not a workflow of", builtStatement(t, kp, repo("o/atbranch"), hexd, "seed3", lbc, BuildType, builderPrefix+"seed2.yml@refs/heads/x@refs/heads/main", hexd)},
		{"subdir", "is not a workflow of", builtStatement(t, kp, repo("o/subdir"), hexd, "seed3", lbc, BuildType, builderPrefix+"x/seed2.yml@refs/heads/main", hexd)},
		{"slashfree", "is not a workflow of", builtStatement(t, kp, repo("o/slashfree"), hexd, "seed3", lbc, BuildType, "x.yml@refs/heads/main", hexd)},
		{"wfempty", "is not a plain <name>.yml", named("wfempty", "")},
		{"wfbare", "is not a plain <name>.yml", named("wfbare", ".yml")},
		{"wfdots", "is not a plain <name>.yml", named("wfdots", "..")},
		{"wfdotdot", "is not a plain <name>.yml", named("wfdotdot", "a..yml")},
		{"wfescape", "is not a plain <name>.yml", named("wfescape", "..%2Fx.yml")},
		{"wfnul", "is not a plain <name>.yml", named("wfnul", "seed2\x00.yml")},
		{"wfascii", "is not a plain <name>.yml", named("wfascii", "séed2.yml")},
		{"wfext", "is not a plain <name>.yml", named("wfext", "seed2.yaml")},
		{"wftail", "is not a plain <name>.yml", named("wftail", "seed2.yml\n")},
		{"sttype", `statement type "x"`, signed(kp, InTotoPayloadType, `{"_type":"x","predicateType":"`+SLSAPredicateType+`"}`)},
		{"notype", `statement type ""`, signed(kp, InTotoPayloadType, `{"predicateType":"`+SLSAPredicateType+`"}`)},
		{"extra", `unknown externalParameters ["Pass" "zz"]`, extra("extra")},
		{"twice", "duplicate object member name", signed(kp, InTotoPayloadType, `{"predicateType":"x","predicateType":"x"}`)},
		{"varianttype", "statement: json: cannot unmarshal", signed(kp, InTotoPayloadType, `{"PredicateType":5}`)},
		{"variant", "case-variant key", signed(kp, InTotoPayloadType, `{"predicateType":"x","PredicateType":"y"}`)},
	} {
		ref := push(t, "o/"+c.n, dsse(string(c.env)))
		_, err := CheckFixedPoint(ref, pin, digest, "seed3", nil)
		if !errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.n, err, c.want)
		}
	}

	// The caller must name a pass, and the tag a live-bootstrap commit.
	if _, err := CheckFixedPoint(ref, pin, digest, "", nil); err == nil || !strings.Contains(err.Error(), "no pass name") {
		t.Errorf("no pass name: %v", err)
	}
	for _, bad := range []string{"t", "lb-short-seed2", "xx-" + lbc + "-seed2", lbc} {
		if _, err := CheckFixedPoint(repo("o/ok")+":"+bad, pin, digest, "seed3", nil); err == nil || !strings.Contains(err.Error(), "does not name a live-bootstrap commit") {
			t.Errorf("tag %s: %v", bad, err)
		}
	}
	if _, err := CheckFixedPoint(repo("o/none")+":"+tag, pin, digest, "seed3", nil); !errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), "no attestation") {
		t.Errorf("no attestation: %v", err)
	}
	// A layer that is not a DSSE envelope is no evidence.
	media := push(t, "o/media", mutate.Addendum{Layer: static.NewLayer(selfStatement(t, kp, repo("o/media"), hexd, hexd), "text/plain")})
	if _, err := CheckFixedPoint(media, pin, digest, "seed3", nil); !errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), "media type") {
		t.Errorf("media type: %v", err)
	}

	// A bad reference or key is refused as such, before the registry is asked.
	for _, c := range [][2]string{{"::", pin}, {ref, "nonsense"}} {
		_, _, want := parseTrusted(c[0], c[1])
		if _, err := CheckFixedPoint(c[0], c[1], digest, "seed3", nil); want == nil || err == nil || err.Error() != want.Error() {
			t.Errorf("%v: %v, want %v", c, err, want)
		}
	}
	for _, c := range [][2]string{
		{"nonsense", `digest "nonsense": cannot parse hash`},
		{"sha512:" + strings.Repeat("a", 128), "only sha256 is supported"},
	} {
		_, err := CheckFixedPoint(ref, pin, c[0], "seed3", nil)
		if err == nil || errors.Is(err, ErrNotFixedPoint) || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("%s: %v, want %q", c[0], err, c[1])
		}
	}
	// A registry that cannot answer is an error, not an answer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, err = CheckFixedPoint(strings.TrimPrefix(srv.URL, "http://")+"/o/r:"+tag, pin, digest, "seed3", nil)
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
