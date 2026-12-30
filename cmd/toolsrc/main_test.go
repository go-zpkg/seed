package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/go-zpkg/seed/internal/seed"
)

const (
	perlBundle   = "../../internal/keyless/testdata/sigstore/perl.tar.gz.sigstore.json"
	trustedRoot  = "../../seed1/tools-keys/" + rootName
	perlGzSHA256 = "3b855066b92491cb40e86affb1ca57d1a388aa43e51b91c7806a32c2f65f96c3"
	perlXzSHA256 = "505cf43912e9480495c344c70260452e32aa2a73c546a026b3f100053b23ce91"
	perlIssuer   = "https://github.com/login/oauth"
)

// fix is a pin list, the key directory, a mirror and a matching artifact
// directory, all signed by one throwaway key. Every URL in the pins is a closed
// local port: a test that reaches for the network fails at once.
type fix struct {
	pins, keys, mirror, art string
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func put(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func newFix(t *testing.T) fix {
	t.Helper()
	e, err := openpgp.NewEntity("t", "", "t@example.org", &packet.Config{Algorithm: packet.PubKeyAlgoEd25519})
	if err != nil {
		t.Fatal(err)
	}
	fpr := hex.EncodeToString(e.PrimaryKey.Fingerprint)
	d := t.TempDir()
	f := fix{pins: filepath.Join(d, "tools-sources.txt"), keys: filepath.Join(d, "keys"), mirror: filepath.Join(d, "mirror"), art: filepath.Join(d, "art")}

	var kb bytes.Buffer
	w, err := armor.Encode(&kb, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(e.Serialize(w), w.Close()); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(f.keys, fpr+".asc"), kb.String())
	put(t, filepath.Join(f.keys, rootName), get(t, trustedRoot))

	detach := func(data []byte) string {
		var b bytes.Buffer
		if err := openpgp.DetachSign(&b, e, bytes.NewReader(data), nil); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	stored, held := []byte("stored tarball"), []byte("mirror-held tarball")
	put(t, f.mirror+"/m.tar.gz", string(held))
	pins := "key " + fpr + " https://127.0.0.1:1/k https://localhost:1/k\n" +
		"src s.tar.xz " + sum(stored) + " " + fpr + " store https://127.0.0.1:1/s https://127.0.0.1:1/s.sig\n" +
		"src m.tar.gz " + sum(held) + " " + fpr + " mirror https://127.0.0.1:1/m https://127.0.0.1:1/m.sig\n"
	put(t, f.pins, pins)
	put(t, f.art+"/s.tar.xz", string(stored))
	put(t, f.art+"/s.tar.xz.sig", detach(stored))
	put(t, f.art+"/m.tar.gz.sig", detach(held))
	put(t, f.art+"/PINS", pins)
	return f
}

func (f fix) args(sub string, more ...string) []string {
	return append([]string{sub, "--pins", f.pins, "--keys", f.keys, "--mirror-dir", f.mirror}, more...)
}

// runPinned runs the command. A crash fails the test: bad input must come back
// as an error.
func runPinned(t *testing.T, pin string, args ...string) (printed string, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%v: panic instead of an error: %v", args, r)
		}
	}()
	c := rootCmd(func(string) string { return "" }, pin)
	var out bytes.Buffer
	c.SetArgs(args)
	c.SetOut(&out)
	c.SetErr(&out)
	err = c.Execute()
	return out.String(), err
}

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runPinned(t, seed.TrustedPublicKey, args...)
}

// wantErr asserts a refusal whose message holds want.
func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want an error with %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got %q, want an error with %q", err, want)
	}
}

func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s exists (%v)", path, err)
	}
}

func TestVerify(t *testing.T) {
	f := newFix(t)
	out, err := run(t, f.args("verify", "--dir", f.art)...)
	if err != nil || !strings.Contains(out, "2 sources verified in "+f.art) {
		t.Fatalf("%v: %s", err, out)
	}

	t.Run("no mirror", func(t *testing.T) {
		_, err := run(t, "verify", "--pins", f.pins, "--keys", f.keys, "--dir", f.art)
		wantErr(t, err, "m.tar.gz")
	})
	t.Run("no dir", func(t *testing.T) {
		_, err := run(t, f.args("verify")...)
		wantErr(t, err, "dir")
	})
	t.Run("tampered", func(t *testing.T) {
		f := newFix(t)
		put(t, f.art+"/s.tar.xz", "stored tarbalL")
		_, err := run(t, f.args("verify", "--dir", f.art)...)
		wantErr(t, err, "s.tar.xz")
	})
	t.Run("other pins", func(t *testing.T) {
		f := newFix(t)
		put(t, f.art+"/PINS", get(t, f.pins)+"# more\n")
		_, err := run(t, f.args("verify", "--dir", f.art)...)
		wantErr(t, err, "against "+f.pins)
	})
}

// Each of the committed files is needed, by both commands that verify.
func TestTheCommittedFilesAreNeeded(t *testing.T) {
	for _, sub := range []string{"verify", "fetch"} {
		t.Run(sub, func(t *testing.T) {
			dirOf := func(f fix) string {
				if sub == "fetch" {
					return filepath.Join(t.TempDir(), "new")
				}
				return f.art
			}
			t.Run("no pins", func(t *testing.T) {
				f := newFix(t)
				f.pins += ".gone"
				if _, err := run(t, f.args(sub, "--dir", dirOf(f))...); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("got %v", err)
				}
			})
			t.Run("bad pins", func(t *testing.T) {
				f := newFix(t)
				put(t, f.pins, "nonsense\n")
				_, err := run(t, f.args(sub, "--dir", dirOf(f))...)
				wantErr(t, err, f.pins+": ")
			})
			t.Run("bad key", func(t *testing.T) {
				f := newFix(t)
				put(t, f.keys+"/x.asc", "not a key")
				_, err := run(t, f.args(sub, "--dir", dirOf(f))...)
				wantErr(t, err, "x.asc")
			})
			t.Run("no trusted root", func(t *testing.T) {
				f := newFix(t)
				if err := os.Remove(filepath.Join(f.keys, rootName)); err != nil {
					t.Fatal(err)
				}
				_, err := run(t, f.args(sub, "--dir", dirOf(f))...)
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("got %v", err)
				}
				wantErr(t, err, rootName)
			})
		})
	}
}

func TestReadRootIsBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "root")
	put(t, p, strings.Repeat("x", maxRootBytes))
	if b, err := readRoot(p); err != nil || len(b) != maxRootBytes {
		t.Fatalf("at the bound: %d bytes, %v", len(b), err)
	}
	put(t, p, strings.Repeat("x", maxRootBytes+1))
	_, err := readRoot(p)
	wantErr(t, err, "is over")
	if _, err := readRoot(t.TempDir()); err == nil {
		t.Error("a directory was read as a trusted root")
	}
}

func TestFetchRefusals(t *testing.T) {
	f := newFix(t)
	t.Run("dir in use", func(t *testing.T) {
		d := t.TempDir()
		put(t, d+"/mine", "x")
		if _, err := run(t, f.args("fetch", "--dir", d)...); err == nil {
			t.Fatal("fetched into a directory in use")
		}
		if get(t, d+"/mine") != "x" {
			t.Error("the file that was there changed")
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "new")
		if _, err := run(t, f.args("fetch", "--dir", d)...); err == nil {
			t.Fatal("fetched from a closed port")
		}
		absent(t, d)
	})
	t.Run("no dir", func(t *testing.T) {
		_, err := run(t, f.args("fetch")...)
		wantErr(t, err, "dir")
	})
}

func TestKeysRefusals(t *testing.T) {
	f := newFix(t)
	out := filepath.Join(t.TempDir(), "k")
	if _, err := run(t, "keys", "--pins", f.pins, "--out", out); err == nil {
		t.Error("keys fetched from closed ports")
	}
	if _, err := run(t, "keys", "--pins", f.pins+".gone", "--out", out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got %v", err)
	}
}

// publish pushes dir as the signed sources artifact, as seedtool publish does.
func publish(t *testing.T, kp *sign.Keypair, ref, dir string) {
	t.Helper()
	tar := filepath.Join(t.TempDir(), "layer.tar")
	w, err := os.Create(tar)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(seed.TarDir(w, dir), w.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Publish(seed.Target{PublicKey: kp.PublicKeyString(), Ref: ref}, tar, nil, string(kp.SecretKeyFile("t"))); err != nil {
		t.Fatal(err)
	}
}

func TestPull(t *testing.T) {
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pin := kp.PublicKeyString()
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	repo := strings.TrimPrefix(srv.URL, "http://") + "/t/seed0"

	f := newFix(t)
	good := repo + ":good"
	publish(t, kp, good, f.art)

	// pull runs one pull into a new directory and returns where things went.
	type result struct {
		out, dir, status, refOut string
		err                      error
	}
	pull := func(t *testing.T, f fix, pin, ref string) result {
		t.Helper()
		d := t.TempDir()
		r := result{dir: d + "/src", status: d + "/status", refOut: d + "/ref"}
		put(t, r.status, "before\n")
		r.out, r.err = runPinned(t, pin, f.args("pull", "--ref", ref, "--dir", r.dir, "--ref-out", r.refOut, "--status-out", r.status)...)
		return r
	}
	refused := func(t *testing.T, r result) {
		t.Helper()
		if r.err == nil {
			t.Fatal("accepted")
		}
		absent(t, r.dir)
		absent(t, r.refOut)
		if s := get(t, r.status); s != "before\n" {
			t.Errorf("status %q after a refusal", s)
		}
	}

	t.Run("pulled", func(t *testing.T) {
		r := pull(t, f, pin, good)
		if r.err != nil {
			t.Fatal(r.err)
		}
		if !strings.Contains(r.out, "pulled "+repo+"@sha256:") || !strings.Contains(r.out, "2 sources") {
			t.Errorf("output %q", r.out)
		}
		if s := get(t, r.status); s != "before\nsources=pulled\n" {
			t.Errorf("status %q", s)
		}
		if s := get(t, r.refOut); !strings.HasPrefix(s, repo+"@sha256:") || !strings.HasSuffix(s, "\n") {
			t.Errorf("ref-out %q", s)
		}
		if s := get(t, r.dir+"/s.tar.xz"); s != "stored tarball" {
			t.Errorf("s.tar.xz holds %q", s)
		}
	})
	t.Run("without the optional outputs", func(t *testing.T) {
		if _, err := runPinned(t, pin, f.args("pull", "--ref", good, "--dir", t.TempDir()+"/src")...); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("absent", func(t *testing.T) {
		r := pull(t, f, pin, repo+":none")
		if r.err != nil {
			t.Fatal(r.err)
		}
		if s := get(t, r.status); s != "before\nsources=absent\n" {
			t.Errorf("status %q", s)
		}
		absent(t, r.dir)
		absent(t, r.refOut)
	})
	t.Run("signed but not what the pins say", func(t *testing.T) {
		bad := newFix(t)
		put(t, bad.art+"/s.tar.xz", "stored tarbalL")
		publish(t, kp, repo+":bad", bad.art)
		r := pull(t, bad, pin, repo+":bad")
		refused(t, r)
		wantErr(t, r.err, "refused")
	})
	t.Run("signed by another key", func(t *testing.T) {
		refused(t, pull(t, f, seed.TrustedPublicKey, good))
	})
	t.Run("registry down is not absent", func(t *testing.T) {
		down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
		defer down.Close()
		r := pull(t, f, pin, strings.TrimPrefix(down.URL, "http://")+"/t/seed0:good")
		refused(t, r)
		if strings.Contains(r.err.Error(), "refused:") {
			t.Errorf("an outage is told as a refusal: %v", r.err)
		}
	})
	t.Run("nothing asked without the committed files", func(t *testing.T) {
		asked := false
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			asked = true
			w.WriteHeader(http.StatusNotFound)
		}))
		defer s.Close()
		f := f
		f.pins += ".gone"
		r := pull(t, f, pin, strings.TrimPrefix(s.URL, "http://")+"/t/seed0:good")
		refused(t, r)
		if asked {
			t.Error("the registry was asked")
		}
	})
	t.Run("ref-out cannot be written", func(t *testing.T) {
		d := t.TempDir()
		put(t, d+"/status", "")
		_, err := runPinned(t, pin, f.args("pull", "--ref", good, "--dir", d+"/src", "--ref-out", d+"/no/ref", "--status-out", d+"/status")...)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("got %v", err)
		}
		if s := get(t, d+"/status"); s != "" {
			t.Errorf("status %q", s)
		}
	})
	t.Run("status-out cannot be written", func(t *testing.T) {
		d := t.TempDir()
		if _, err := runPinned(t, pin, f.args("pull", "--ref", good, "--dir", d+"/src", "--status-out", d+"/no/status")...); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("flags", func(t *testing.T) {
		_, err := runPinned(t, pin, f.args("pull", "--dir", t.TempDir()+"/src")...)
		wantErr(t, err, "ref")
		_, err = runPinned(t, pin, f.args("pull", "--ref", good)...)
		wantErr(t, err, "dir")
	})
}

// bundleSAN reads the e-mail address out of the certificate of a bundle, so that
// the tests do not repeat a person's address.
func bundleSAN(t *testing.T, bundle string) string {
	t.Helper()
	var b struct {
		VerificationMaterial struct {
			Certificate struct {
				RawBytes []byte `json:"rawBytes"`
			} `json:"certificate"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal([]byte(bundle), &b); err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.EmailAddresses) != 1 {
		t.Fatalf("%d e-mail addresses in the certificate, want 1", len(c.EmailAddresses))
	}
	return c.EmailAddresses[0]
}

// The real bundle passes through the wiring, and each argument lands where it
// belongs.
func TestKeylessWith(t *testing.T) {
	bundle := get(t, perlBundle)
	san := bundleSAN(t, bundle)
	check := keylessWith([]byte(get(t, trustedRoot)))
	if err := check([]byte(bundle), perlGzSHA256, perlIssuer, san); err != nil {
		t.Fatalf("the real bundle is refused: %v", err)
	}
	for name, a := range map[string][3]string{
		"digest":   {perlXzSHA256, perlIssuer, san},
		"issuer":   {perlGzSHA256, "https://accounts.google.com", san},
		"identity": {perlGzSHA256, perlIssuer, "x" + san},
	} {
		if err := check([]byte(bundle), a[0], a[1], a[2]); err == nil {
			t.Errorf("accepted with another %s", name)
		}
	}
	if err := keylessWith([]byte("{}"))([]byte(bundle), perlGzSHA256, perlIssuer, san); err == nil {
		t.Error("accepted under an empty trusted root")
	}
}

// A file of ours under perl's real bundle: the verifier is wired in, and says no.
func TestVerifyChecksSigstorePins(t *testing.T) {
	f := newFix(t)
	bundle := get(t, perlBundle)
	ours := "not perl"
	pins := get(t, f.pins) + "sigstore p.tar.gz " + sum([]byte(ours)) + " " + perlIssuer + " " + bundleSAN(t, bundle) +
		" store https://127.0.0.1:1/p https://127.0.0.1:1/p.sigstore\n"
	put(t, f.pins, pins)
	put(t, f.art+"/PINS", pins)
	put(t, f.art+"/p.tar.gz", ours)
	put(t, f.art+"/p.tar.gz.sig", bundle)
	_, err := run(t, f.args("verify", "--dir", f.art)...)
	wantErr(t, err, "p.tar.gz")
	if strings.Contains(err.Error(), "does not verify sigstore bundles") {
		t.Errorf("no verifier was wired in: %v", err)
	}
}

func TestMainExitsOneOnError(t *testing.T) {
	oldArgs, oldExit := os.Args, osExit
	defer func() { os.Args, osExit = oldArgs, oldExit }()
	code := -1
	osExit = func(c int) { code = c }
	os.Args = []string{"toolsrc", "verify", "--pins", filepath.Join(t.TempDir(), "gone"), "--dir", "x"}
	main()
	if code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
}
