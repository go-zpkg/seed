package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/seed/internal/seed"
	"github.com/google/go-containerregistry/pkg/registry"
)

func TestExplainDiffPublished(t *testing.T) {
	p := publishTree(t)
	out, err := runPinned(t, noEnv, p.pin, "image", "explain-diff", "--ref", p.ref, "--expect-digest", p.digest, "--dir", p.tree)
	if err != nil || !strings.Contains(out, "0 entries differ") {
		t.Fatalf("published vs its own tree: %v\n%s", err, out)
	}
	changed := t.TempDir()
	put(t, filepath.Join(changed, "a", "f"), "payload")
	put(t, filepath.Join(changed, "g"), "changed")
	out, err = runPinned(t, noEnv, p.pin, "image", "explain-diff", "--ref", p.ref, "--dir", changed)
	if err == nil || !strings.Contains(out, "UNEXPLAINED g") {
		t.Errorf("changed tree: %v\n%s", err, out)
	}
}

// The registry that answers the listing pass and then fails the second read must
// give an error, never a verdict.
func TestExplainDiffPublishedSecondReadFails(t *testing.T) {
	inner := registry.New()
	armed := false
	manifests := 0
	failAt := 0 // fail every manifest GET from the failAt-th on; 0 = never
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if armed && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/manifests/") {
			if manifests++; failAt > 0 && manifests >= failAt {
				http.Error(w, "gone", http.StatusInternalServerError)
				return
			}
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ref := strings.TrimPrefix(srv.URL, "http://") + "/o/r:t"
	tree := filepath.Join(t.TempDir(), "tree")
	put(t, filepath.Join(tree, "f"), "payload")
	if _, err := runPinned(t, envKey(kp.SecretKeyFile("t")), kp.PublicKeyString(), "publish", "--ref", ref, "--dir", tree); err != nil {
		t.Fatal(err)
	}
	armed = true
	explain := func() (out string, err error) {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("registry failure panicked: %v", p)
			}
		}()
		return runPinned(t, noEnv, kp.PublicKeyString(), "image", "explain-diff", "--ref", ref, "--dir", tree)
	}
	// An unfaulted run counts the manifest GETs the command makes in all.
	if out, err := explain(); err != nil || !strings.Contains(out, "0 entries differ") {
		t.Fatalf("unfaulted run: %v\n%s", err, out)
	}
	total := manifests
	if total < 2 {
		t.Fatalf("the command made %d manifest GETs, want a listing and a second read", total)
	}
	// Failing the k-th GET and every later one, for each k, covers the listing
	// pass and the second read alike: each must be an error carrying the
	// registry's status, never a verdict.
	for k := 1; k <= total; k++ {
		manifests, failAt = 0, k
		out, err := explain()
		if err == nil || !strings.Contains(err.Error(), "500") || strings.Contains(out, "verdict:") {
			t.Errorf("manifest GET %d of %d failing: %v\n%s", k, total, err, out)
		}
	}
}

// runNoPanic runs the CLI and turns a panic into a failure that names it, so a
// missing error check is an assertion, not a crash that happens to be red.
func runNoPanic(t *testing.T, name string, args ...string) (out string, err error) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
			t.Errorf("%s: panicked: %v", name, p)
		}
	}()
	return run(t, noEnv, args...)
}

func TestExplainDiffCmd(t *testing.T) {
	mk := func(name, body string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("same\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "b.txt"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := seed.TarDir(f, dir); err != nil {
			t.Fatal(err)
		}
		return path
	}
	a, b, c := mk("a.tar", "one\n"), mk("b.tar", "one\n"), mk("c.tar", "two\n")

	out, err := run(t, noEnv, "image", "explain-diff", "--layer-tar", a, "--tar", b)
	if err != nil || !strings.Contains(out, "0 entries differ") || !strings.Contains(out, "verdict: EXPLAINED") {
		t.Errorf("identical trees: %v\n%s", err, out)
	}

	// A plain file that differs holds no old prefix: nothing explains it.
	out, err = run(t, noEnv, "image", "explain-diff", "--layer-tar", a, "--tar", c)
	if err == nil || !strings.Contains(out, "UNEXPLAINED b.txt") || !strings.Contains(out, "verdict: UNEXPLAINED") {
		t.Errorf("different trees: %v\n%s", err, out)
	}

	// Each stage's own failure is reported, not turned into a verdict.
	missing := filepath.Join(t.TempDir(), "absent.tar")
	for name, args := range map[string][]string{
		"first tree unreadable":  {"image", "explain-diff", "--layer-tar", missing, "--tar", b},
		"second tree unreadable": {"image", "explain-diff", "--layer-tar", a, "--tar", missing},
		"empty old prefix":       {"image", "explain-diff", "--layer-tar", a, "--tar", c, "--old-prefix", ""},
	} {
		out, err := runNoPanic(t, name, args...)
		if err == nil || !strings.Contains(err.Error(), "absent.tar") && name != "empty old prefix" || strings.Contains(out, "verdict:") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}

	for _, args := range [][]string{
		{"image", "explain-diff", "--tar", b},
		{"image", "explain-diff", "--layer-tar", a},
		{"image", "explain-diff", "--layer-tar", a, "--ref", "x/y:z", "--tar", b},
		{"image", "explain-diff", "--layer-tar", a, "--tar", b, "--dir", t.TempDir()},
	} {
		if _, err := run(t, noEnv, args...); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
}
