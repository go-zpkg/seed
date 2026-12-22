package seed

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Each test here asserts WHERE a refusal came from (its message or its
// sentinel), not only that an error happened: a guard whose error would be
// replaced by a later, different one must be held by a test that tells them
// apart.

type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if len(p) > f.n {
		n := f.n
		f.n = 0
		return n, errors.New("disk full")
	}
	f.n -= len(p)
	return len(p), nil
}

func TestArmorEntityWriteFailures(t *testing.T) {
	e := newEntity(t, "k")
	var full bytes.Buffer
	if err := armorEntity(&full, e); err != nil {
		t.Fatal(err)
	}
	for n := 0; n < full.Len(); n++ {
		if err := armorEntity(&failAfter{n}, e); err == nil {
			t.Fatalf("a write failure after %d of %d bytes was not reported", n, full.Len())
		}
	}
}

func TestParsePinsErrors(t *testing.T) {
	boom := errors.New("boom")
	if _, err := ParsePins(iotest.ErrReader(boom)); !errors.Is(err, boom) {
		t.Fatalf("read error: %v", err)
	}
	long := "# " + strings.Repeat("a", maxLine+10) + "\n"
	if _, err := ParsePins(strings.NewReader(long)); !errors.Is(err, bufio.ErrTooLong) {
		t.Fatalf("overlong line: %v", err)
	}
	if _, err := ParsePins(strings.NewReader("key x\n")); err == nil || !strings.Contains(err.Error(), "wants 4 fields") {
		t.Fatalf("short key line: %v", err)
	}
	if _, err := ParsePins(strings.NewReader("src a b\n")); err == nil || !strings.Contains(err.Error(), "wants 7 fields") {
		t.Fatalf("short src line: %v", err)
	}
}

func TestHostOf(t *testing.T) {
	if h := hostOf("https://a.example/x"); h != "a.example" {
		t.Fatalf("%q", h)
	}
	if h := hostOf("http://[::1"); h != "" {
		t.Fatalf("an unparsable URL has host %q", h)
	}
}

func TestLoadKeysErrors(t *testing.T) {
	if _, err := LoadKeys(filepath.Join(t.TempDir(), "bad[")); !errors.Is(err, filepath.ErrBadPattern) {
		t.Fatalf("bad glob: %v", err)
	}
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "x.asc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeys(d); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("an unreadable key file must be a read error: %v", err)
	}
	d = t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "y.asc"), []byte("not a key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeys(d); err == nil || !strings.Contains(err.Error(), "y.asc") {
		t.Fatalf("malformed key: %v", err)
	}
}

func armoredSig(t *testing.T, sig []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := armor.Encode(&b, "PGP SIGNATURE", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(sig); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestVerifySigErrorOrigins(t *testing.T) {
	signer := newEntity(t, "signer")
	keys := openpgp.EntityList{signer}
	data := []byte("d")
	sig := detach(t, signer, data)
	verify := func(sig []byte) error { return VerifySig(keys, fprOf(signer), bytes.NewReader(data), sig) }

	if err := verify(armoredSig(t, sig)); err != nil {
		t.Fatalf("armored signature refused: %v", err)
	}
	if err := verify([]byte("-----BEGIN PGP X\n")); err == nil || !strings.Contains(err.Error(), "armored signature") {
		t.Fatalf("bad armor: %v", err)
	}
	arm := armoredSig(t, sig)
	i := bytes.Index(arm, []byte("\n\n")) + 2
	arm[i+8] = '!'
	if err := verify(arm); err == nil || strings.Contains(err.Error(), "signature packet") {
		t.Fatalf("a corrupt armor body must be reported as such: %v", err)
	}
	if err := verify([]byte("garbage")); err == nil || !strings.Contains(err.Error(), "signature packet") || strings.Contains(err.Error(), "not a signature packet") {
		t.Fatalf("garbage: %v", err)
	}
	var pk bytes.Buffer
	if err := signer.PrimaryKey.Serialize(&pk); err != nil {
		t.Fatal(err)
	}
	if err := verify(pk.Bytes()); err == nil || !strings.Contains(err.Error(), "not a signature packet") {
		t.Fatalf("a key packet as signature: %v", err)
	}
	stranger := newEntity(t, "stranger")
	if err := VerifySig(openpgp.EntityList{stranger}, fprOf(stranger), bytes.NewReader(data), sig); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Fatalf("unknown issuer: %v", err)
	}
	if err := VerifySig(keys, strings.Repeat("0", 40), bytes.NewReader(data), sig); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("other pinned fingerprint: %v", err)
	}
}

func TestHTTPGetErrorOrigins(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/404":
			http.NotFound(w, r)
		case "/short":
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("abc"))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer srv.Close()
	var b bytes.Buffer
	if err := httpGet(srv.Client(), srv.URL+"/404", 1000, &b); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("a 404 with a small body: %v", err)
	}
	b.Reset()
	if err := httpGet(srv.Client(), srv.URL+"/short", 1000, &b); err == nil || !strings.Contains(err.Error(), "GET") {
		t.Fatalf("a body cut short: %v", err)
	}
	c := NewClient()
	c.Transport = srv.Client().Transport
	if err := httpGet(c, srv.URL+"/loop", 1000, &b); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("a redirect loop: %v", err)
	}
	gone := httptest.NewTLSServer(http.NotFoundHandler())
	cl, u := gone.Client(), gone.URL
	gone.Close()
	if err := httpGet(cl, u, 1000, &b); err == nil {
		t.Fatal("an unreachable server answered")
	}
}

type hookRT struct {
	rt http.RoundTripper
	on func(*http.Request)
}

func (h hookRT) RoundTrip(r *http.Request) (*http.Response, error) {
	h.on(r)
	return h.rt.RoundTrip(r)
}

func (f *fixture) hooked(on func(*http.Request)) *http.Client {
	return &http.Client{Transport: hookRT{f.srv.Client().Transport, on}}
}

func (f *fixture) with(i int, edit func(*SrcPin)) *Pins {
	p := *f.pins
	p.Srcs = append([]SrcPin(nil), f.pins.Srcs...)
	edit(&p.Srcs[i])
	return &p
}

func wantErr(t *testing.T, err error, sub string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), sub) {
		t.Fatalf("want an error containing %q, got %v", sub, err)
	}
}

func TestFetchSourcesErrorOrigins(t *testing.T) {
	f := newFixture(t)
	u := f.srv.URL
	fetch := func(p *Pins, c *http.Client, mirror string) (string, error) {
		out := filepath.Join(t.TempDir(), "out")
		return out, FetchSources(p, f.keys, out, mirror, c)
	}
	t.Run("signature download fails", func(t *testing.T) {
		_, err := fetch(f.with(0, func(s *SrcPin) { s.SigURL = u + "/missing.sig" }), f.srv.Client(), f.mirror)
		wantErr(t, err, "404")
	})
	t.Run("tarball download fails", func(t *testing.T) {
		_, err := fetch(f.with(0, func(s *SrcPin) { s.URL = u + "/missing" }), f.srv.Client(), f.mirror)
		wantErr(t, err, "404")
	})
	t.Run("mirror-held source without a mirror", func(t *testing.T) {
		_, err := fetch(f.pins, f.srv.Client(), "")
		wantErr(t, err, "mirror-dir")
	})
	t.Run("rename onto a directory fails", func(t *testing.T) {
		var out string
		c := f.hooked(func(r *http.Request) {
			if r.URL.Path == "/plain" {
				d := filepath.Join(out, "plain-1.tar.gz")
				os.MkdirAll(d, 0o755)
				os.WriteFile(filepath.Join(d, "x"), []byte("x"), 0o644)
			}
		})
		out = filepath.Join(t.TempDir(), "out")
		err := FetchSources(f.pins, f.keys, out, f.mirror, c)
		wantErr(t, err, "rename")
	})
	t.Run("signature file cannot be written", func(t *testing.T) {
		var out string
		c := f.hooked(func(r *http.Request) {
			if r.URL.Path == "/plain.sig" {
				os.MkdirAll(filepath.Join(out, "plain-1.tar.gz.sig"), 0o755)
			}
		})
		out = filepath.Join(t.TempDir(), "out")
		err := FetchSources(f.pins, f.keys, out, f.mirror, c)
		wantErr(t, err, "plain-1.tar.gz.sig")
	})
}

func fetched(t *testing.T, f *fixture) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "out")
	if err := FetchSources(f.pins, f.keys, out, f.mirror, f.srv.Client()); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifySourcesErrorOrigins(t *testing.T) {
	f := newFixture(t)
	out := fetched(t, f)
	if err := VerifySources(f.pins, f.keys, filepath.Join(t.TempDir(), "none"), f.mirror); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent directory: %v", err)
	}
	wantErr(t, VerifySources(f.pins, f.keys, out, ""), "mirror-dir")
}

func TestCheckFileErrorOrigins(t *testing.T) {
	signer := newEntity(t, "signer")
	keys := openpgp.EntityList{signer}
	content := []byte("not an xz stream")
	s := SrcPin{Name: "n", SHA256: hexSum(content), Signer: fprOf(signer)}
	sig := detach(t, signer, content)
	d := t.TempDir()
	if err := checkFile(s, filepath.Join(d, "none"), sig, keys); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent file: %v", err)
	}
	if err := checkFile(s, d, sig, keys); err == nil || strings.Contains(err.Error(), "sha256") {
		t.Fatalf("a directory is a read failure, not a checksum mismatch: %v", err)
	}
	p := filepath.Join(d, "n")
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkFile(s, p, sig, keys); err != nil {
		t.Fatalf("plain file: %v", err)
	}
	s.Unxz = true
	if err := checkFile(s, p, sig, keys); err == nil || !strings.HasPrefix(err.Error(), "n:") || strings.Contains(err.Error(), "signature") {
		t.Fatalf("non-xz source: %v", err)
	}
}

type keyFix struct {
	srv *httptest.Server
	e   *openpgp.Entity
}

func serveKeys(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func serialized(t *testing.T, es ...*openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, e := range es {
		if err := e.Serialize(&b); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func TestFetchKeyErrorOrigins(t *testing.T) {
	e, other := newEntity(t, "k"), newEntity(t, "o")
	one := serialized(t, e)
	srv := serveKeys(t, map[string][]byte{"/one": one, "/other": serialized(t, other)})
	c := srv.Client()

	_, err := FetchKey(KeyPin{Fpr: fprOf(e), URLA: srv.URL + "/missing", URLB: srv.URL + "/one"}, c)
	wantErr(t, err, "404")
	_, err = FetchKey(KeyPin{Fpr: fprOf(e), URLA: srv.URL + "/one", URLB: srv.URL + "/missing"}, c)
	wantErr(t, err, "404")
	_, err = FetchKey(KeyPin{Fpr: fprOf(e), URLA: srv.URL + "/other", URLB: srv.URL + "/one"}, c)
	wantErr(t, err, "/other: no key")

	// A signing subkey that host A lists and host B does not.
	withoutSub := serialized(t, e)
	if err := e.AddSigningSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoEd25519}); err != nil {
		t.Fatal(err)
	}
	srv2 := serveKeys(t, map[string][]byte{"/a": serialized(t, e), "/b": withoutSub})
	_, err = FetchKey(KeyPin{Fpr: fprOf(e), URLA: srv2.URL + "/a", URLB: srv2.URL + "/b"}, srv2.Client())
	wantErr(t, err, "signing subkey")
	if _, err := FetchKey(KeyPin{Fpr: fprOf(e), URLA: srv2.URL + "/a", URLB: srv2.URL + "/a"}, srv2.Client()); err != nil {
		t.Fatalf("hosts that agree: %v", err)
	}
}

func TestFindEntity(t *testing.T) {
	e, other := newEntity(t, "k"), newEntity(t, "o")
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	for name, ring := range map[string][]byte{
		"wanted last":  serialized(t, other, e),
		"wanted first": serialized(t, e, other),
	} {
		got, err := findEntity(ring, fprOf(e))
		if err != nil || got == nil || fprOf(got) != fprOf(e) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := findEntity(serialized(t, other, other), fprOf(e))
	wantErr(t, err, "among 2")

	// A group whose primary key cannot be read is not the wanted one.
	junk := []byte{0xC6, 3, 4, 0, 0}
	if got, err := findEntity(cat(junk, serialized(t, e)), fprOf(e)); err != nil || got == nil {
		t.Fatalf("malformed group before the wanted one: %v", err)
	}

	// The wanted primary key with a user ID that has no self-signature.
	var broken bytes.Buffer
	if err := e.PrimaryKey.Serialize(&broken); err != nil {
		t.Fatal(err)
	}
	if err := packet.NewUserId("x", "", "x@example.org").Serialize(&broken); err != nil {
		t.Fatal(err)
	}
	_, err = findEntity(cat(broken.Bytes(), serialized(t, other)), fprOf(e))
	wantErr(t, err, "key "+fprOf(e))
	if err != nil && strings.Contains(err.Error(), "entities in its packet group") {
		t.Fatalf("a key-ring parse failure reported as a count: %v", err)
	}
	_, err = findEntity(broken.Bytes(), fprOf(e))
	wantErr(t, err, "key "+fprOf(e))

	// A bare primary key packet: no entity can be read from the group.
	var bare bytes.Buffer
	if err := e.PrimaryKey.Serialize(&bare); err != nil {
		t.Fatal(err)
	}
	if _, err := findEntity(bare.Bytes(), fprOf(e)); err == nil {
		t.Fatal("a primary key without identity accepted")
	}

	// A truncated packet is a read error, not the end of the ring.
	if _, err := findEntity([]byte{0xC6, 100, 1, 2, 3}, fprOf(e)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated packet: %v", err)
	}

	// Armored input with a text preamble, bad armor and a corrupt body.
	var arm bytes.Buffer
	if err := armorEntity(&arm, e); err != nil {
		t.Fatal(err)
	}
	if got, err := findEntity(cat([]byte("a listing\n\n"), arm.Bytes()), fprOf(e)); err != nil || got == nil {
		t.Fatalf("armor after a preamble: %v", err)
	}
	_, err = findEntity([]byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: x\n"), fprOf(e))
	if err == nil || strings.Contains(err.Error(), "no key") {
		t.Fatalf("bad armor: %v", err)
	}
	// The armor body is read to the end before any packet is parsed: its own
	// error must come back, not whatever the truncated bytes parse to.
	bad := append([]byte(nil), arm.Bytes()...)
	bad[bytes.Index(bad, []byte("\n\n"))+10] = '!'
	var ce base64.CorruptInputError
	if _, err := findEntity(bad, fprOf(e)); !errors.As(err, &ce) {
		t.Fatalf("corrupt armor body: %v", err)
	}
}

func TestSeams(t *testing.T) {
	e, other := newEntity(t, "k"), newEntity(t, "o")
	boom := errors.New("boom")
	srv := serveKeys(t, map[string][]byte{"/a": serialized(t, e)})
	pin := KeyPin{Fpr: fprOf(e), URLA: srv.URL + "/a", URLB: srv.URL + "/a"}

	old := serializeEntity
	t.Cleanup(func() { serializeEntity = old })
	serializeEntity = func(*openpgp.Entity, io.Writer) error { return boom }
	if err := armorEntity(io.Discard, e); !errors.Is(err, boom) {
		t.Fatalf("armorEntity: %v", err)
	}
	if _, err := FetchKey(pin, srv.Client()); !errors.Is(err, boom) {
		t.Fatalf("FetchKey: %v", err)
	}
	serializeEntity = old

	oldRing := readKeyRing
	t.Cleanup(func() { readKeyRing = oldRing })
	for name, l := range map[string]openpgp.EntityList{
		"none": nil,
		"two":  {e, other},
	} {
		readKeyRing = func(io.Reader) (openpgp.EntityList, error) { return l, nil }
		_, err := findEntity(serialized(t, e), fprOf(e))
		wantErr(t, err, "entities in its packet group")
		if err != nil && !strings.Contains(err.Error(), "key "+fprOf(e)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWriteKeysErrorOrigins(t *testing.T) {
	e := newEntity(t, "k")
	one := serialized(t, e)
	srv := serveKeys(t, map[string][]byte{"/a": one, "/b": one})
	c := srv.Client()

	file := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeys(&Pins{}, filepath.Join(file, "sub"), c); err == nil {
		t.Fatal("a directory under a file was made")
	}
	missing := &Pins{Keys: []KeyPin{{Fpr: fprOf(e), URLA: srv.URL + "/none", URLB: srv.URL + "/b"}}}
	wantErr(t, WriteKeys(missing, t.TempDir(), c), "404")

	good := &Pins{Keys: []KeyPin{{Fpr: fprOf(e), URLA: srv.URL + "/a", URLB: srv.URL + "/b"}}}
	d := t.TempDir()
	if err := WriteKeys(good, d, c); err != nil {
		t.Fatal(err)
	}
	blocked := t.TempDir()
	if err := os.Mkdir(filepath.Join(blocked, fprOf(e)+".asc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteKeys(good, blocked, c); err == nil {
		t.Fatal("a key written over a directory")
	}
}
