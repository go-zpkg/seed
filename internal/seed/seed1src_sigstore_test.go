package seed

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testIssuer   = "https://issuer.example/oauth"
	testIdentity = "releaser@upstream.example"
)

// sigstoreLine is a well-formed line; edit changes its fields.
func sigstoreLine(edit func(f []string) []string) string {
	f := []string{"sigstore", "x-1.tar.gz", strings.Repeat("b", 64), testIssuer, testIdentity, "store", "https://a.example/x", "https://a.example/x.json"}
	if edit != nil {
		f = edit(f)
	}
	return strings.Join(f, " ") + "\n"
}

func TestParseSigstoreLine(t *testing.T) {
	for _, held := range []string{"store", "mirror"} {
		p, err := ParsePins(strings.NewReader(sigstoreLine(func(f []string) []string { f[5] = held; return f })))
		if err != nil {
			t.Fatalf("%s: %v", held, err)
		}
		if len(p.Srcs) != 1 {
			t.Fatalf("%s: %d sources", held, len(p.Srcs))
		}
		s := p.Srcs[0]
		if s.Store != (held == "store") || s.Mirror != (held == "mirror") {
			t.Fatalf("%s: store=%t mirror=%t", held, s.Store, s.Mirror)
		}
		if s.Name != "x-1.tar.gz" || s.SHA256 != strings.Repeat("b", 64) || s.Issuer != testIssuer || s.Identity != testIdentity ||
			s.URL != "https://a.example/x" || s.SigURL != "https://a.example/x.json" || s.Signer != "" || s.Unxz {
			t.Fatalf("%s: %+v", held, s)
		}
	}
}

func TestParseSigstoreLineRefuses(t *testing.T) {
	set := func(i int, v string) func([]string) []string {
		return func(f []string) []string { f[i] = v; return f }
	}
	for _, c := range []struct {
		name string
		edit func([]string) []string
		want string
	}{
		{"a field short", func(f []string) []string { return f[:7] }, "wants 8 fields, has 7"},
		{"a field more", func(f []string) []string { return append(f, "y") }, "wants 8 fields, has 9"},
		{"no flag", set(5, "-"), "neither store nor mirror"},
		{"an unxz flag", set(5, "store,unxz"), "neither store nor mirror"},
		{"a name with a slash", set(1, "../x"), "../x"},
		{"a short checksum", set(2, "bb"), "bb"},
		{"an issuer without https", set(3, "http://issuer.example"), `"http://issuer.example" is not a plain https URL`},
		{"an issuer that is no URL", set(3, "github"), `"github" is not a plain https URL`},
		{"a file URL without https", set(6, "http://a.example/x"), "not a plain https URL"},
		{"a bundle URL without https", set(7, "http://a.example/x.json"), "not a plain https URL"},
		{"the pin list's own name", set(1, pinsName), "reserved"},
		{"a signature's name", set(1, "x.sig"), "reserved"},
	} {
		t.Run(c.name, func(t *testing.T) {
			noCrash(t, func() {
				_, err := ParsePins(strings.NewReader(sigstoreLine(c.edit)))
				wantErr(t, err, c.want)
				wantErr(t, err, "line 1")
			})
		})
	}
	t.Run("twice", func(t *testing.T) {
		_, err := ParsePins(strings.NewReader(sigstoreLine(nil) + sigstoreLine(nil)))
		wantErr(t, err, "source x-1.tar.gz twice")
	})
	t.Run("a src line of the same name", func(t *testing.T) {
		fpr := strings.Repeat("a", 40)
		src := "key " + fpr + " https://a.example/k https://b.example/k\n" +
			"src x-1.tar.gz " + strings.Repeat("b", 64) + " " + fpr + " store https://a.example/x https://a.example/x.sig\n"
		_, err := ParsePins(strings.NewReader(sigstoreLine(nil) + src))
		wantErr(t, err, "source x-1.tar.gz twice")
		_, err = ParsePins(strings.NewReader(src + sigstoreLine(nil)))
		wantErr(t, err, "source x-1.tar.gz twice")
	})
	// A sigstore line does not lift the key requirement from the src lines
	// that follow it.
	t.Run("a later src line without its key", func(t *testing.T) {
		src := "src y " + strings.Repeat("c", 64) + " " + strings.Repeat("a", 40) + " store https://a.example/y https://a.example/y.sig\n"
		_, err := ParsePins(strings.NewReader(sigstoreLine(nil) + src))
		wantErr(t, err, "has no key line")
	})
}

// sigstoreFixture is newFixture with its first source, plain-1.tar.gz, pinned
// by a sigstore line whose bundle is the file served at /plain.sig.
func sigstoreFixture(t *testing.T) (*fixture, SrcPin) {
	t.Helper()
	f := newFixture(t)
	old := f.pins.Srcs[0]
	src := fmt.Sprintf("src %s %s %s store %s %s", old.Name, old.SHA256, old.Signer, old.URL, old.SigURL)
	line := fmt.Sprintf("sigstore %s %s %s %s store %s %s", old.Name, old.SHA256, testIssuer, testIdentity, old.URL, old.SigURL)
	raw := strings.Replace(string(f.pins.Raw), src, line, 1)
	if raw == string(f.pins.Raw) {
		t.Fatal("the fixture's first source line was not replaced")
	}
	p, err := ParsePins(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	f.pins = p
	return f, p.Srcs[0]
}

func TestFetchAndVerifySigstoreSource(t *testing.T) {
	f, s := sigstoreFixture(t)
	bundle := []byte(nil)
	calls := 0
	refusal := errors.New("wrong identity")
	var answer error
	f.pins.UseKeyless(func(b []byte, digest, issuer, identity string) error {
		calls++
		bundle = b
		if digest != s.SHA256 || issuer != testIssuer || identity != testIdentity {
			t.Errorf("verifier asked about %s %s %s", digest, issuer, identity)
		}
		return answer
	})
	out := fetched(t, f)
	if calls != 1 {
		t.Fatalf("fetch called the verifier %d times, for one sigstore source", calls)
	}
	stored, err := os.ReadFile(filepath.Join(out, s.SigName()))
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) != string(bundle) {
		t.Fatal("the stored bundle is not the one that was verified")
	}
	if err := VerifySources(f.pins, f.keys, out, f.mirror); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("verify did not call the verifier: %d calls", calls)
	}

	answer = refusal
	if err := VerifySources(f.pins, f.keys, out, f.mirror); !errors.Is(err, refusal) || !strings.Contains(err.Error(), s.Name) {
		t.Fatalf("verify with a refused bundle: %v", err)
	}
	if err := FetchSources(f.pins, f.keys, filepath.Join(t.TempDir(), "out"), f.mirror, f.srv.Client()); !errors.Is(err, refusal) {
		t.Fatalf("fetch with a refused bundle: %v", err)
	}
}

// Without a verifier a sigstore source is refused: its checksum alone, or an
// OpenPGP signature of it by a key that we hold, is not enough.
func TestSigstoreSourceWithoutVerifier(t *testing.T) {
	f, _ := sigstoreFixture(t)
	const want = "does not verify sigstore bundles"
	noCrash(t, func() {
		wantErr(t, FetchSources(f.pins, f.keys, filepath.Join(t.TempDir(), "out"), f.mirror, f.srv.Client()), want)
	})

	f.pins.UseKeyless(func([]byte, string, string, string) error { return nil })
	out := fetched(t, f)
	f.pins.UseKeyless(nil)
	noCrash(t, func() {
		wantErr(t, VerifySources(f.pins, f.keys, out, f.mirror), want)
	})
}

// The verifier sees only files that match the pinned checksum.
func TestSigstoreChecksumFirst(t *testing.T) {
	p := filepath.Join(t.TempDir(), "n")
	if err := os.WriteFile(p, []byte("other bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := SrcPin{Name: "n", SHA256: hexSum([]byte("content")), Issuer: testIssuer, Identity: testIdentity,
		keyless: func([]byte, string, string, string) error {
			t.Error("the verifier was called on a file with the wrong checksum")
			return nil
		}}
	wantErr(t, checkFile(s, p, nil, nil), "pinned "+s.SHA256)
}
