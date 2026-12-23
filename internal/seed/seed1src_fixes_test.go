package seed

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestVerifySigPacketCount(t *testing.T) {
	signer := newEntity(t, "signer")
	data := []byte("d")
	ring := openpgp.EntityList{signer}
	sig := detach(t, signer, data)

	if err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), sig); err != nil {
		t.Fatalf("single packet refused: %v", err)
	}
	for name, in := range map[string][]byte{
		"doubled":        append(append([]byte{}, sig...), sig...),
		"trailing junk":  append(append([]byte{}, sig...), 0x00),
		"trailing sig 2": append(append([]byte{}, sig...), detach(t, signer, []byte("other"))...),
	} {
		err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), in)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	err := VerifySig(ring, fprOf(signer), bytes.NewReader(data), append(append([]byte{}, sig...), sig...))
	if err == nil || !strings.Contains(err.Error(), "more than one packet") {
		t.Fatalf("doubled: %v", err)
	}
}

func TestVerifySigFutureCreation(t *testing.T) {
	signer := newEntity(t, "signer")
	data := []byte("d")
	sig := detach(t, signer, data)
	old := nowFn
	defer func() { nowFn = old }()
	nowFn = func() time.Time { return time.Now().Add(-time.Hour) }
	err := VerifySig(openpgp.EntityList{signer}, fprOf(signer), bytes.NewReader(data), sig)
	if err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("future-dated signature: %v", err)
	}
	nowFn = old
	if err := VerifySig(openpgp.EntityList{signer}, fprOf(signer), bytes.NewReader(data), sig); err != nil {
		t.Fatal(err)
	}
}

func serializeOne(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Two hosts that differ in a revocation or in a signing subkey are not an
// answer, whichever host holds the extra fact.
func TestFetchKeyDivergence(t *testing.T) {
	cases := map[string]func(e *openpgp.Entity){
		"primary revoked": func(e *openpgp.Entity) {
			if err := e.RevokeKey(packet.NoReason, "t", nil); err != nil {
				t.Fatal(err)
			}
		},
		"signing subkey added": func(e *openpgp.Entity) {
			if err := e.AddSigningSubkey(nil); err != nil {
				t.Fatal(err)
			}
		},
		"subkey revoked": func(e *openpgp.Entity) {
			if err := e.RevokeSubkey(&e.Subkeys[len(e.Subkeys)-1], packet.NoReason, "t", nil); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, mutate := range cases {
		for _, swap := range []bool{false, true} {
			e := newEntity(t, "k")
			if name == "subkey revoked" || name == "signing subkey added" {
				if err := e.AddSigningSubkey(nil); err != nil {
					t.Fatal(err)
				}
			}
			before := serializeOne(t, e)
			mutate(e)
			after := serializeOne(t, e)
			a, b := before, after
			if swap {
				a, b = after, before
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/a":
					w.Write(a)
				case "/b":
					w.Write(b)
				default:
					http.NotFound(w, r)
				}
			}))
			k := KeyPin{Fpr: fprOf(e), URLA: srv.URL + "/a", URLB: srv.URL + "/b"}
			_, err := FetchKey(k, srv.Client())
			srv.Close()
			if err == nil || !strings.Contains(err.Error(), "diverge") {
				t.Errorf("%s (swap=%v): %v", name, swap, err)
			}
		}
	}
}

// go-crypto has no API to revoke one identity, so the identity branch is held
// on in-memory entities.
func TestSameKeyStateIdentityRevocation(t *testing.T) {
	a, b := newEntity(t, "k"), newEntity(t, "k")
	if err := sameKeyState(a, a); err != nil {
		t.Fatal(err)
	}
	for name, id := range b.Identities {
		a.Identities[name] = &openpgp.Identity{Name: name, Revocations: []*packet.Signature{{}}}
		b.Identities[name] = id
	}
	// The only shared identity is revoked on one side: nothing live is shared.
	for _, p := range [][2]*openpgp.Entity{{a, b}, {b, a}} {
		if err := sameKeyState(p[0], p[1]); err == nil || !strings.Contains(err.Error(), "share no identity") {
			t.Fatalf("only identity revoked on one side: %v", err)
		}
	}
	// An obsolete address revoked on one host only (a stale keyring predates the
	// revocation) does not make the key unusable while another identity is shared.
	for _, e := range []*openpgp.Entity{a, b} {
		e.Identities["other"] = &openpgp.Identity{Name: "other"}
	}
	for _, p := range [][2]*openpgp.Entity{{a, b}, {b, a}} {
		if err := sameKeyState(p[0], p[1]); err != nil {
			t.Fatalf("one identity revoked on one host, another shared live: %v", err)
		}
	}
}

// Two hosts that share no identity (or none that is unrevoked on both) are not
// two copies of one key's state, in either host order.
func TestSameKeyStateIdentitySets(t *testing.T) {
	a, b := newEntity(t, "x"), newEntity(t, "y")
	for _, p := range [][2]*openpgp.Entity{{a, b}, {b, a}} {
		if err := sameKeyState(p[0], p[1]); err == nil || !strings.Contains(err.Error(), "share no identity") {
			t.Fatalf("no common identity: %v", err)
		}
	}
}

// keys.openpgp.org drops identities (unverified, revoked) that other hosts keep:
// sets that differ but share a live identity are one key state, in either order,
// whichever side holds the extra identity.
func TestSameKeyStateExtraIdentityTolerated(t *testing.T) {
	a := newEntity(t, "x")
	c := newEntity(t, "x")
	c.Identities = map[string]*openpgp.Identity{}
	for n, id := range a.Identities {
		c.Identities[n] = id
	}
	c.Identities["extra"] = &openpgp.Identity{Name: "extra"}
	c.Identities["gone"] = &openpgp.Identity{Name: "gone", Revocations: []*packet.Signature{{}}}
	for _, p := range [][2]*openpgp.Entity{{a, c}, {c, a}} {
		if err := sameKeyState(p[0], p[1]); err != nil {
			t.Fatalf("extra identities on one host: %v", err)
		}
	}
	// The only shared identity revoked on both sides: nothing live is shared.
	for _, e := range []*openpgp.Entity{a, c} {
		for _, id := range e.Identities {
			if id.Name != "extra" && id.Name != "gone" {
				id.Revocations = []*packet.Signature{{}}
			}
		}
	}
	for _, p := range [][2]*openpgp.Entity{{a, c}, {c, a}} {
		if err := sameKeyState(p[0], p[1]); err == nil || !strings.Contains(err.Error(), "share no identity") {
			t.Fatalf("shared identity revoked on both: %v", err)
		}
	}
}

// A subkey with no flags subpacket is accepted by legacyRing as a signer, so
// its revocation on one host only must be seen too.
func TestSameKeyStateFlaglessSubkey(t *testing.T) {
	a, b := newEntity(t, "k"), newEntity(t, "k")
	for _, e := range []*openpgp.Entity{a, b} {
		if err := e.AddSigningSubkey(nil); err != nil {
			t.Fatal(err)
		}
		sk := e.Subkeys[len(e.Subkeys)-1]
		sk.Sig.FlagsValid = false
	}
	b.Subkeys = append([]openpgp.Subkey{}, a.Subkeys...)
	b.Identities = a.Identities
	b.Subkeys[len(b.Subkeys)-1].Revocations = []*packet.Signature{{}}
	for _, p := range [][2]*openpgp.Entity{{a, b}, {b, a}} {
		if err := sameKeyState(p[0], p[1]); err == nil {
			t.Fatal("flagless subkey revoked on one host only: accepted")
		}
	}
}

// An entry that is wanted but is not a regular file: an entry that is wanted but is not a regular
// file (a symlink standing in for a tarball) is refused by the file-type
// check, not by the name check.
func TestVerifySourcesRefusesWantedSymlink(t *testing.T) {
	f := newFixture(t)
	out := filepath.Join(t.TempDir(), "out")
	if err := FetchSources(f.pins, f.keys, out, f.mirror, f.srv.Client()); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(out, "plain-1.tar.gz")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(out, "PINS"), p); err != nil {
		t.Skip(err)
	}
	err := VerifySources(f.pins, f.keys, out, f.mirror)
	if err == nil || !strings.Contains(err.Error(), "unexpected entry") || !strings.Contains(err.Error(), "plain-1.tar.gz") {
		t.Fatalf("symlink for a wanted file: %v", err)
	}
}
