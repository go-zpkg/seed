package keyless

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	perlGzSHA256 = "3b855066b92491cb40e86affb1ca57d1a388aa43e51b91c7806a32c2f65f96c3"
	perlXzSHA256 = "505cf43912e9480495c344c70260452e32aa2a73c546a026b3f100053b23ce91"
	perlIssuer   = "https://github.com/login/oauth"
)

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bundleSAN reads the e-mail address out of the certificate of a bundle, so that
// the tests do not repeat a person's address.
func bundleSAN(t *testing.T, bundleJSON []byte) string {
	t.Helper()
	var b struct {
		VerificationMaterial struct {
			Certificate struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			Chain struct {
				Certificates []struct {
					RawBytes string `json:"rawBytes"`
				} `json:"certificates"`
			} `json:"x509CertificateChain"`
		} `json:"verificationMaterial"`
	}
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		t.Fatal(err)
	}
	raw := b.VerificationMaterial.Certificate.RawBytes
	if raw == "" && len(b.VerificationMaterial.Chain.Certificates) > 0 {
		raw = b.VerificationMaterial.Chain.Certificates[0].RawBytes
	}
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.EmailAddresses) != 1 {
		t.Fatalf("%d e-mail addresses in the certificate, want 1", len(c.EmailAddresses))
	}
	return c.EmailAddresses[0]
}

// Both bundles that cpan.org serves for perl 5.44.0, the one named after the
// .tar.xz too, sign the .tar.gz.
func TestVerifyKeylessPerl(t *testing.T) {
	root := readFixture(t, "../../seed1/tools-keys/sigstore-trusted-root.json")
	for _, name := range []string{"perl.tar.gz.sigstore.json", "perl.tar.xz.sigstore.bundle"} {
		t.Run(name, func(t *testing.T) {
			b := readFixture(t, "testdata/sigstore/"+name)
			san := bundleSAN(t, b)
			if err := VerifyKeyless(root, b, perlGzSHA256, perlIssuer, san); err != nil {
				t.Fatalf("the real bundle is refused: %v", err)
			}
			if err := VerifyKeyless(root, b, perlXzSHA256, perlIssuer, san); err == nil {
				t.Fatal("accepted for the .tar.xz, which it does not sign")
			}
		})
	}
}

// An attestation about the file is refused for being one, before its signature
// is looked at.
func TestVerifyKeylessRefusesAttestation(t *testing.T) {
	root := readFixture(t, "../../seed1/tools-keys/sigstore-trusted-root.json")
	good := readFixture(t, "testdata/sigstore/perl.tar.gz.sigstore.json")
	var b map[string]json.RawMessage
	if err := json.Unmarshal(good, &b); err != nil {
		t.Fatal(err)
	}
	if _, ok := b["messageSignature"]; !ok {
		t.Fatal("no messageSignature in the fixture")
	}
	delete(b, "messageSignature")
	b["dsseEnvelope"] = json.RawMessage(`{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"sig":"AAAA"}]}`)
	att, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyKeyless(root, att, perlGzSHA256, perlIssuer, bundleSAN(t, good))
	if err == nil || !strings.Contains(err.Error(), "an attestation, not a signature") {
		t.Fatalf("attestation: %v", err)
	}
}

// without returns the JSON object doc with the member at path taken out.
func without(t *testing.T, doc []byte, path ...string) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil {
		t.Fatal(err)
	}
	inner, ok := m[path[0]]
	if !ok {
		t.Fatalf("no %s in the fixture", path[0])
	}
	if len(path) == 1 {
		delete(m, path[0])
	} else {
		m[path[0]] = without(t, inner, path[1:]...)
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The value that comes with the error is a good one: a verifier that drops the
// error would accept the bundle, and not merely crash.
func TestVerifyKeylessRefusesWhenItCannotBeSetUp(t *testing.T) {
	trusted := readFixture(t, "../../seed1/tools-keys/sigstore-trusted-root.json")
	good := readFixture(t, "testdata/sigstore/perl.tar.gz.sigstore.json")
	san := bundleSAN(t, good)
	boom := errors.New("boom")
	check := func(t *testing.T) {
		t.Helper()
		if err := VerifyKeyless(trusted, good, perlGzSHA256, perlIssuer, san); !errors.Is(err, boom) {
			t.Fatalf("got %v, want the error of the set-up", err)
		}
	}
	t.Run("verifier", func(t *testing.T) {
		real := newVerifier
		defer func() { newVerifier = real }()
		newVerifier = func(tm root.TrustedMaterial, o ...verify.VerifierOption) (*verify.Verifier, error) {
			v, err := real(tm, o...)
			return v, errors.Join(err, boom)
		}
		check(t)
	})
	t.Run("identity", func(t *testing.T) {
		real := newIdentity
		defer func() { newIdentity = real }()
		newIdentity = func(issuer, issuerRE, san, sanRE string) (verify.CertificateIdentity, error) {
			id, err := real(issuer, issuerRE, san, sanRE)
			return id, errors.Join(err, boom)
		}
		check(t)
	})
}

func TestVerifyKeylessRefuses(t *testing.T) {
	root := readFixture(t, "../../seed1/tools-keys/sigstore-trusted-root.json")
	good := readFixture(t, "testdata/sigstore/perl.tar.gz.sigstore.json")
	san := bundleSAN(t, good)
	// Every "signature" value in turn: the file's own and the log's promise.
	const mark = `"signature":`
	if !bytes.Contains(good, []byte(mark)) {
		t.Fatalf("no %s in the fixture", mark)
	}
	forged := bytes.Clone(good)
	i := bytes.LastIndex(forged, []byte(mark)) + len(mark)
	for forged[i] != '"' {
		i++
	}
	i += 12 // inside the base64 text, past the DER header
	if forged[i] == 'A' {
		forged[i] = 'B'
	} else {
		forged[i] = 'A'
	}
	for _, c := range []struct {
		name                     string
		root, bundle             []byte
		digest, issuer, identity string
		want                     string
	}{
		{"no issuer", root, good, perlGzSHA256, "", san, "needs both"},
		{"no identity", root, good, perlGzSHA256, perlIssuer, "", "needs both"},
		{"other issuer", root, good, perlGzSHA256, "https://accounts.google.com", san, "sigstore bundle"},
		{"other identity", root, good, perlGzSHA256, perlIssuer, "x" + san, "sigstore bundle"},
		{"identity is not a pattern", root, good, perlGzSHA256, perlIssuer, ".*", "sigstore bundle"},
		{"short digest", root, good, perlGzSHA256[:62], perlIssuer, san, "64 hex digits"},
		{"digest not hex", root, good, strings.Repeat("z", 64), perlIssuer, san, "64 hex digits"},
		{"forged signature", root, forged, perlGzSHA256, perlIssuer, san, "sigstore bundle"},
		// Each says which step refused: a later one would refuse these too.
		{"empty bundle", root, []byte("{}"), perlGzSHA256, perlIssuer, san, "sigstore bundle: error getting bundle version"},
		{"no signature", root, without(t, good, "messageSignature"), perlGzSHA256, perlIssuer, san, "missing bundle content"},
		{"no digest in the signature", root, without(t, good, "messageSignature", "messageDigest"), perlGzSHA256, perlIssuer, san, "sigstore bundle: validation error: missing verification material"},
		{"empty root", []byte("{}"), good, perlGzSHA256, perlIssuer, san, "sigstore trusted root: unsupported TrustedRoot media type"},
		{"root is not JSON", []byte("x"), good, perlGzSHA256, perlIssuer, san, "sigstore trusted root: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			// Bad input is refused with an error, never by a crash.
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic instead of an error: %v", r)
				}
			}()
			err := VerifyKeyless(c.root, c.bundle, c.digest, c.issuer, c.identity)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not say %q", err, c.want)
			}
		})
	}
}
