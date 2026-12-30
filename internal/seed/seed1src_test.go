package seed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ulikunitz/xz"
)

func newEntity(t testing.TB, name string) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity(name, "", name+"@example.org", &packet.Config{Algorithm: packet.PubKeyAlgoEd25519})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func fprOf(e *openpgp.Entity) string { return hex.EncodeToString(e.PrimaryKey.Fingerprint) }

func detach(t testing.TB, e *openpgp.Entity, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := openpgp.DetachSign(&b, e, bytes.NewReader(data), nil); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func hexSum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func xzBytes(t testing.TB, b []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := xz.NewWriter(&out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestParsePins(t *testing.T) {
	fpr := strings.Repeat("a", 40)
	sha := strings.Repeat("b", 64)
	key := "key " + fpr + " https://a.example/k https://b.example/k\n"
	ok := key + "src x-1.tar.xz " + sha + " " + fpr + " store https://a.example/x https://a.example/x.sig\n"
	p, err := ParsePins(strings.NewReader(ok))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Keys) != 1 || len(p.Srcs) != 1 || !p.Srcs[0].Store || p.Srcs[0].Mirror || p.Srcs[0].Unxz {
		t.Fatalf("parsed %+v", p)
	}
	if string(p.Raw) != ok {
		t.Fatal("Raw is not the input")
	}
	src := func(rest string) string { return key + "src " + rest + "\n" }
	bad := map[string]string{
		"unknown line":      "foo bar\n",
		"key arity":         "key " + fpr + " https://a.example/k\n",
		"short fpr":         "key abc https://a.example/k https://b.example/k\n",
		"upper fpr":         "key " + strings.Repeat("A", 40) + " https://a.example/k https://b.example/k\n",
		"http key":          "key " + fpr + " http://a.example/k https://b.example/k\n",
		"same host":         "key " + fpr + " https://a.example/k1 https://a.example/k2\n",
		"userinfo":          "key " + fpr + " https://u:p@a.example/k https://b.example/k\n",
		"duplicate key":     key + key,
		"both flags":        src("x " + sha + " " + fpr + " store,mirror https://a.example/x https://a.example/x.sig"),
		"no flag":           src("x " + sha + " " + fpr + " - https://a.example/x https://a.example/x.sig"),
		"unknown flag":      src("x " + sha + " " + fpr + " store,zip https://a.example/x https://a.example/x.sig"),
		"short sha":         src("x abc " + fpr + " store https://a.example/x https://a.example/x.sig"),
		"reserved PINS":     src("PINS " + sha + " " + fpr + " store https://a.example/x https://a.example/x.sig"),
		"reserved sig":      src("x.sig " + sha + " " + fpr + " store https://a.example/x https://a.example/x.sig"),
		"path in name":      src("../x " + sha + " " + fpr + " store https://a.example/x https://a.example/x.sig"),
		"unkeyed signer":    src("x " + sha + " " + strings.Repeat("c", 40) + " store https://a.example/x https://a.example/x.sig"),
		"http source":       src("x " + sha + " " + fpr + " store http://a.example/x https://a.example/x.sig"),
		"duplicate source":  src("x "+sha+" "+fpr+" store https://a.example/x https://a.example/x.sig") + "src x " + sha + " " + fpr + " store https://a.example/x https://a.example/x.sig\n",
		"src arity":         src("x " + sha),
		"oversized pinlist": strings.Repeat("#\n", maxPinsBytes),
	}
	for name, in := range bad {
		if _, err := ParsePins(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifySig(t *testing.T) {
	signer, other := newEntity(t, "signer"), newEntity(t, "other")
	data := []byte("release tarball")
	sig := detach(t, signer, data)
	ring := openpgp.EntityList{signer, other}

	if err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), sig); err != nil {
		t.Fatalf("good signature refused: %v", err)
	}
	// Armored form is accepted too.
	var arm bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&arm, signer, bytes.NewReader(data), nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), arm.Bytes()); err != nil {
		t.Fatalf("armored signature refused: %v", err)
	}
	// Tampered data.
	if err := VerifySig(ring, fprOf(signer), strings.NewReader("release tarbalL"), sig); err == nil {
		t.Fatal("tampered data accepted")
	}
	// A valid signature by another key in the ring is not the pinned signer.
	if err := VerifySig(ring, fprOf(other), bytes.NewReader(data), sig); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("wrong signer: %v", err)
	}
	// A signer absent from the ring.
	if err := VerifySig(openpgp.EntityList{other}, fprOf(signer), bytes.NewReader(data), sig); err == nil {
		t.Fatal("unknown signer accepted")
	}
	// Garbage.
	if err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), []byte("not a signature")); err == nil {
		t.Fatal("garbage accepted")
	}
	if err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), nil); err == nil {
		t.Fatal("empty signature accepted")
	}
}

// A signature that carries its own expiry is refused; one made by a revoked
// key is refused.
func TestVerifySigRefusals(t *testing.T) {
	signer := newEntity(t, "signer")
	data := []byte("d")
	var b bytes.Buffer
	life := uint32(3600)
	cfg := &packet.Config{SigLifetimeSecs: life}
	if err := openpgp.DetachSign(&b, signer, bytes.NewReader(data), cfg); err != nil {
		t.Fatal(err)
	}
	if err := VerifySig(openpgp.EntityList{signer}, fprOf(signer), bytes.NewReader(data), b.Bytes()); err == nil {
		t.Fatal("self-expiring signature accepted")
	}

	revoked := newEntity(t, "revoked")
	sig := detach(t, revoked, data)
	if err := revoked.RevokeKey(packet.NoReason, "test", nil); err != nil {
		t.Fatal(err)
	}
	if err := VerifySig(openpgp.EntityList{revoked}, fprOf(revoked), bytes.NewReader(data), sig); err == nil {
		t.Fatal("revoked key accepted")
	}
}

func TestStrictLimit(t *testing.T) {
	l := &strictLimit{r: strings.NewReader("0123456789"), n: 4, what: "x"}
	if _, err := io.ReadAll(l); err == nil {
		t.Fatal("stream longer than the bound read as complete")
	}
	l = &strictLimit{r: strings.NewReader("0123"), n: 4, what: "x"}
	if b, err := io.ReadAll(l); err != nil || string(b) != "0123" {
		t.Fatalf("exact fit: %q %v", b, err)
	}
}

func TestHTTPGetBound(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Write(bytes.Repeat([]byte("x"), 1000))
		case "/404":
			http.NotFound(w, r)
		default:
			w.Write([]byte("ok"))
		}
	}))
	defer srv.Close()
	var b bytes.Buffer
	if err := httpGet(srv.Client(), srv.URL+"/big", 999, &b); err == nil {
		t.Fatal("oversized body accepted")
	}
	b.Reset()
	if err := httpGet(srv.Client(), srv.URL+"/big", 1000, &b); err != nil {
		t.Fatalf("exact size refused: %v", err)
	}
	if err := httpGet(srv.Client(), srv.URL+"/404", 10, &b); err == nil {
		t.Fatal("404 accepted")
	}
}

func TestClientRefusesHTTPRedirect(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("x")) }))
	defer plain.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer srv.Close()
	c := NewClient()
	c.Transport = srv.Client().Transport
	if _, err := c.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("https to http redirect followed: %v", err)
	}
}

type fixture struct {
	srv     *httptest.Server
	signer  *openpgp.Entity
	keys    openpgp.EntityList
	pins    *Pins
	mirror  string
	tarball []byte
}

// newFixture serves a stored tarball (xz of a tar, signed over the tar), a
// stored plain tarball, and a signature for a mirror-held one.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{signer: newEntity(t, "signer")}
	f.keys = openpgp.EntityList{f.signer}
	tar := []byte("pretend tar stream")
	xzd := xzBytes(t, tar)
	plain := []byte("plain tarball")
	held := []byte("mirror-held tarball")
	files := map[string][]byte{
		"/plain":      plain,
		"/plain.sig":  detach(t, f.signer, plain),
		"/kern.xz":    xzd,
		"/kern.sign":  detach(t, f.signer, tar),
		"/held.sig":   detach(t, f.signer, held),
		"/held":       held,
		"/never-used": nil,
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(f.srv.Close)
	f.mirror = t.TempDir()
	if err := os.WriteFile(filepath.Join(f.mirror, "held-1.tar.gz"), held, 0o644); err != nil {
		t.Fatal(err)
	}
	fpr := fprOf(f.signer)
	u := f.srv.URL
	pins := fmt.Sprintf("key %s https://a.example/k https://b.example/k\n", fpr) +
		fmt.Sprintf("src plain-1.tar.gz %s %s store %s/plain %s/plain.sig\n", hexSum(plain), fpr, u, u) +
		fmt.Sprintf("src kern-1.tar.xz %s %s store,unxz %s/kern.xz %s/kern.sign\n", hexSum(xzd), fpr, u, u) +
		fmt.Sprintf("src held-1.tar.gz %s %s mirror %s/held %s/held.sig\n", hexSum(held), fpr, u, u)
	p, err := ParsePins(strings.NewReader(pins))
	if err != nil {
		t.Fatal(err)
	}
	f.pins = p
	return f
}

func TestFetchAndVerifySources(t *testing.T) {
	f := newFixture(t)
	out := filepath.Join(t.TempDir(), "out")
	if err := FetchSources(f.pins, f.keys, out, f.mirror, f.srv.Client()); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(out)
	if len(ents) != 6 { // PINS, 2 stored tarballs, 3 signatures; the mirror-held tarball is not copied
		t.Fatalf("%d entries in the artifact", len(ents))
	}
	if _, err := os.Stat(filepath.Join(out, "held-1.tar.gz")); err == nil {
		t.Fatal("mirror-held tarball copied into the artifact")
	}
	if err := VerifySources(f.pins, f.keys, out, f.mirror); err != nil {
		t.Fatalf("verify: %v", err)
	}

	t.Run("mirror dir required", func(t *testing.T) {
		if err := VerifySources(f.pins, f.keys, out, ""); err == nil {
			t.Fatal("verified without the mirror")
		}
	})
	t.Run("tampered stored tarball", func(t *testing.T) {
		p := filepath.Join(out, "plain-1.tar.gz")
		orig, _ := os.ReadFile(p)
		os.WriteFile(p, append([]byte("x"), orig...), 0o644)
		defer os.WriteFile(p, orig, 0o644)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil {
			t.Fatal("tampered tarball verified")
		}
	})
	t.Run("tampered mirror file", func(t *testing.T) {
		p := filepath.Join(f.mirror, "held-1.tar.gz")
		orig, _ := os.ReadFile(p)
		os.WriteFile(p, []byte("evil"), 0o644)
		defer os.WriteFile(p, orig, 0o644)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil {
			t.Fatal("tampered mirror file verified")
		}
	})
	t.Run("swapped signature", func(t *testing.T) {
		a, b := filepath.Join(out, "plain-1.tar.gz.sig"), filepath.Join(out, "held-1.tar.gz.sig")
		ab, _ := os.ReadFile(a)
		bb, _ := os.ReadFile(b)
		os.WriteFile(a, bb, 0o644)
		defer os.WriteFile(a, ab, 0o644)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil {
			t.Fatal("wrong signature verified")
		}
	})
	t.Run("extra file", func(t *testing.T) {
		p := filepath.Join(out, "extra")
		os.WriteFile(p, []byte("x"), 0o644)
		defer os.Remove(p)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil {
			t.Fatal("extra file accepted")
		}
	})
	t.Run("missing file", func(t *testing.T) {
		p := filepath.Join(out, "plain-1.tar.gz.sig")
		orig, _ := os.ReadFile(p)
		os.Remove(p)
		defer os.WriteFile(p, orig, 0o644)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil {
			t.Fatal("missing file accepted")
		}
	})
	t.Run("PINS differ", func(t *testing.T) {
		p := filepath.Join(out, "PINS")
		orig, _ := os.ReadFile(p)
		os.WriteFile(p, append(orig, '#'), 0o644)
		defer os.WriteFile(p, orig, 0o644)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil || !strings.Contains(err.Error(), "bump") {
			t.Fatalf("stale PINS: %v", err)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		// An unwanted name is refused by the name check; the wanted-name
		// case, which reaches the file-type check, is
		// TestVerifySourcesRefusesWantedSymlink.
		p := filepath.Join(out, "link")
		if err := os.Symlink("PINS", p); err != nil {
			t.Skip(err)
		}
		defer os.Remove(p)
		if err := VerifySources(f.pins, f.keys, out, f.mirror); err == nil {
			t.Fatal("symlink accepted")
		}
	})
}

func TestFetchSourcesRefusals(t *testing.T) {
	f := newFixture(t)
	t.Run("non-empty out", func(t *testing.T) {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "x"), nil, 0o644)
		if err := FetchSources(f.pins, f.keys, d, f.mirror, f.srv.Client()); err == nil {
			t.Fatal("wrote into a non-empty directory")
		}
	})
	t.Run("no mirror dir", func(t *testing.T) {
		if err := FetchSources(f.pins, f.keys, filepath.Join(t.TempDir(), "o"), "", f.srv.Client()); err == nil {
			t.Fatal("mirror-held source fetched without a mirror")
		}
	})
	t.Run("wrong checksum pin", func(t *testing.T) {
		p := *f.pins
		p.Srcs = append([]SrcPin(nil), f.pins.Srcs...)
		p.Srcs[0].SHA256 = strings.Repeat("0", 64)
		if err := FetchSources(&p, f.keys, filepath.Join(t.TempDir(), "o"), f.mirror, f.srv.Client()); err == nil || !strings.Contains(err.Error(), "pinned") {
			t.Fatalf("checksum mismatch: %v", err)
		}
	})
	t.Run("signer not in ring", func(t *testing.T) {
		if err := FetchSources(f.pins, openpgp.EntityList{newEntity(t, "x")}, filepath.Join(t.TempDir(), "o"), f.mirror, f.srv.Client()); err == nil {
			t.Fatal("unknown signer accepted")
		}
	})
	t.Run("no partial tarball left on refusal", func(t *testing.T) {
		d := filepath.Join(t.TempDir(), "o")
		p := *f.pins
		p.Srcs = append([]SrcPin(nil), f.pins.Srcs...)
		p.Srcs[0].SHA256 = strings.Repeat("0", 64)
		FetchSources(&p, f.keys, d, f.mirror, f.srv.Client())
		if _, err := os.Stat(d); err == nil {
			t.Fatal("a refused fetch left its directory behind")
		}
	})
	t.Run("a refused non-empty out is not deleted", func(t *testing.T) {
		d := t.TempDir()
		keep := filepath.Join(d, "keep")
		os.WriteFile(keep, []byte("mine"), 0o644)
		FetchSources(f.pins, f.keys, d, f.mirror, f.srv.Client())
		if b, err := os.ReadFile(keep); err != nil || string(b) != "mine" {
			t.Fatalf("the caller's file was destroyed: %v %q", err, b)
		}
	})
	t.Run("an empty out is removed on failure too", func(t *testing.T) {
		d := t.TempDir()
		p := *f.pins
		p.Srcs = append([]SrcPin(nil), f.pins.Srcs...)
		p.Srcs[0].SHA256 = strings.Repeat("0", 64)
		if err := FetchSources(&p, f.keys, d, f.mirror, f.srv.Client()); err == nil {
			t.Fatal("accepted")
		}
		if _, err := os.Stat(d); err == nil {
			t.Fatal("left behind")
		}
	})
}

// The signature of an xz source covers the decompressed stream: a
// decompression bomb is cut at the bound, not read to the end.
func TestUnxzBomb(t *testing.T) {
	bomb := xzBytes(t, make([]byte, 1<<20))
	s := SrcPin{Name: "b", Unxz: true}
	r, err := s.reader(bytes.NewReader(bomb))
	if err != nil {
		t.Fatal(err)
	}
	sl := r.(*strictLimit)
	sl.n = 1 << 10
	if _, err := io.Copy(io.Discard, sl); err == nil {
		t.Fatal("bomb read past its bound")
	}
	if _, err := s.reader(strings.NewReader("not xz")); err == nil {
		t.Fatal("non-xz accepted")
	}
}

func TestFetchKey(t *testing.T) {
	e := newEntity(t, "k")
	other := newEntity(t, "o")
	var ring, ringB, otherArm bytes.Buffer
	for _, x := range []*openpgp.Entity{other, e} {
		if err := x.Serialize(&ring); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Serialize(&ringB); err != nil {
		t.Fatal(err)
	}
	if err := other.Serialize(&otherArm); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ring":
			w.Write(ring.Bytes())
		case "/one":
			w.Write(ringB.Bytes())
		case "/other":
			w.Write(otherArm.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := KeyPin{Fpr: fprOf(e), URLA: srv.URL + "/ring", URLB: srv.URL + "/one"}
	armored, err := FetchKey(k, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	l, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armored))
	if err != nil || len(l) != 1 || fprOf(l[0]) != k.Fpr {
		t.Fatalf("round trip: %v %d", err, len(l))
	}
	// Host B serves a different key: refused.
	k.URLB = srv.URL + "/other"
	if _, err := FetchKey(k, srv.Client()); err == nil {
		t.Fatal("hosts that disagree accepted")
	}
	// Fingerprint absent from host A.
	k = KeyPin{Fpr: strings.Repeat("1", 40), URLA: srv.URL + "/ring", URLB: srv.URL + "/one"}
	if _, err := FetchKey(k, srv.Client()); err == nil {
		t.Fatal("absent key accepted")
	}
}

func TestLoadKeysCommitted(t *testing.T) {
	// Each committed pin list has its own directory of keys, which holds the keys
	// of its signers and no other.
	for _, l := range []struct{ pins, keys string }{
		{"sources.txt", "keys"},
		{"tools-sources.txt", "tools-keys"},
	} {
		t.Run(l.pins, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "seed1", l.pins))
			if err != nil {
				t.Fatal(err)
			}
			p, err := ParsePins(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			keys, err := LoadKeys(filepath.Join("..", "..", "seed1", l.keys))
			if err != nil {
				t.Fatal(err)
			}
			have := map[string]bool{}
			for _, e := range keys {
				have[fprOf(e)] = true
			}
			for _, k := range p.Keys {
				if !have[k.Fpr] {
					t.Errorf("no committed key for %s", k.Fpr)
				}
			}
			if len(keys) != len(p.Keys) {
				t.Errorf("%d committed keys, %d pinned", len(keys), len(p.Keys))
			}
		})
	}
}

func FuzzParsePins(f *testing.F) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "seed1", "sources.txt"))
	if err == nil {
		f.Add(raw)
	}
	f.Add([]byte("key " + strings.Repeat("a", 40) + " https://a/k https://b/k\n"))
	f.Add([]byte("src x " + strings.Repeat("b", 64) + " " + strings.Repeat("a", 40) + " store https://a/x https://a/x.sig\n"))
	f.Add([]byte("sigstore x " + strings.Repeat("b", 64) + " https://i/o me@x.example store https://a/x https://a/x.json\n"))
	f.Add([]byte("# only a comment"))
	f.Fuzz(func(t *testing.T, in []byte) {
		p, err := ParsePins(bytes.NewReader(in))
		if err != nil {
			return
		}
		// Whatever parses has names that cannot escape the artifact directory.
		for _, s := range p.Srcs {
			if strings.ContainsAny(s.Name, "/\\") || s.Name == ".." || s.Name == "." {
				t.Fatalf("unsafe name %q", s.Name)
			}
		}
	})
}

func FuzzVerifySig(f *testing.F) {
	e := newEntity(f, "fz")
	ring := openpgp.EntityList{e}
	good := detach(f, e, []byte("data"))
	f.Add(good)
	f.Add(append(append([]byte{}, good...), good...))
	f.Add([]byte{})
	f.Add([]byte("-----BEGIN PGP SIGNATURE-----\n\n-----END PGP SIGNATURE-----\n"))
	f.Fuzz(func(t *testing.T, sig []byte) {
		err := VerifySig(ring, fprOf(e), strings.NewReader("data"), sig)
		if err == nil && !bytes.Equal(sig, good) {
			// Only a re-encoding of the genuine signature may verify; a
			// pass on arbitrary bytes would be a forgery.
			if !bytes.Contains(sig, good[:8]) {
				t.Fatalf("accepted %q", sig)
			}
		}
	})
}
