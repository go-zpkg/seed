package seed

// The seed1-sources artifact: the upstream tarballs seed1 is built from that
// live-bootstrap's distfile mirror does not hold (glibc, the Linux kernel, and
// any tarball upgraded for glibc), each verified against its upstream OpenPGP
// signature, plus the detached signatures of the mirror-held tarballs
// (gcc, binutils, gmp, mpfr, mpc), checked here against the mirror's bytes.
//
// seed1/sources.txt is the pin list (grammar in ParsePins); seed1/keys holds
// the signers' public keys, written by `seedtool sources1 keys` from two
// independent hosts.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	pgperrors "github.com/ProtonMail/go-crypto/openpgp/errors"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ulikunitz/xz"
)

// Bounds: the largest real input is the Linux tarball (about 150 MB xz, 1.5 GB
// unpacked); a signature or a key is a few kilobytes.
const (
	maxSrcBytes  = 512 << 20
	maxSigBytes  = 64 << 10
	maxKeyBytes  = 16 << 20
	maxUnxzBytes = 4 << 30
	pinsName     = "PINS"
	maxPinsBytes = 1 << 20
)

// KeyPin names a signer by the full fingerprint of its primary key and two
// independent hosts that publish it.
type KeyPin struct {
	Fpr  string
	URLA string
	URLB string
}

// SrcPin is one upstream tarball. Signer is the primary fingerprint that must
// have signed it. Exactly one of Store (the tarball goes into the artifact) and
// Mirror (it is already in seed0-sources under Name; only its signature is
// stored) holds. Unxz means the signature covers the decompressed stream
// (kernel.org signs the tar, not the .xz).
//
// A source whose upstream publishes a sigstore bundle and no OpenPGP signature
// has Issuer and Identity in place of Signer: the bundle must carry a
// certificate that this issuer gave to exactly this identity. SigURL is then
// the URL of the bundle.
type SrcPin struct {
	Name, SHA256, Signer string
	Store, Mirror, Unxz  bool
	URL, SigURL          string
	Issuer, Identity     string

	keyless KeylessFunc
}

// KeylessFunc checks that bundle is a sigstore signature of the file whose
// sha256 is digest, made by identity as issuer vouched for it.
type KeylessFunc func(bundle []byte, digest, issuer, identity string) error

// UseKeyless gives every sigstore source its verifier. The verifier is passed
// in because it links sigstore-go, which seedtool, the program that holds the
// signing key, must not; without one, a sigstore source is refused.
func (p *Pins) UseKeyless(fn KeylessFunc) {
	for i := range p.Srcs {
		p.Srcs[i].keyless = fn
	}
}

// SigName is the file name the signature is stored under.
func (s SrcPin) SigName() string { return s.Name + ".sig" }

// Pins is a parsed seed1/sources.txt; Raw is its exact bytes.
type Pins struct {
	Keys []KeyPin
	Srcs []SrcPin
	Raw  []byte
}

func validFpr(s string) error {
	if len(s) != 40 {
		return fmt.Errorf("fingerprint %q is not 40 hex digits", s)
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return fmt.Errorf("fingerprint %q is not lower-case hex", s)
		}
	}
	return nil
}

func validHTTPS(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("url %q is not a plain https URL", s)
	}
	return nil
}

// ParsePins parses the pin list:
//
//	key <fpr> <urlA> <urlB>
//	src <name> <sha256> <fpr> <flags> <url> <sig-url>
//	sigstore <name> <sha256> <issuer> <identity> store|mirror <url> <bundle-url>
//
// flags is a comma list of store|mirror, unxz, or "-". '#' starts a comment.
func ParsePins(r io.Reader) (*Pins, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxPinsBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPinsBytes {
		return nil, errors.New("pin list too large")
	}
	p := &Pins{Raw: raw}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 4096), maxLine+2)
	keys := map[string]bool{}
	names := map[string]bool{}
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		fail := func(e error) error { return fmt.Errorf("line %d: %w", n, e) }
		if f[0] == "sigstore" {
			s, err := parseSigstore(f)
			if err != nil {
				return nil, fail(err)
			}
			if names[s.Name] {
				return nil, fail(fmt.Errorf("source %s twice", s.Name))
			}
			names[s.Name] = true
			p.Srcs = append(p.Srcs, s)
			continue
		}
		switch f[0] {
		case "key":
			if len(f) != 4 {
				return nil, fail(fmt.Errorf("key line wants 4 fields, has %d", len(f)))
			}
			k := KeyPin{f[1], f[2], f[3]}
			if err := errors.Join(validFpr(k.Fpr), validHTTPS(k.URLA), validHTTPS(k.URLB)); err != nil {
				return nil, fail(err)
			}
			if k.URLA == k.URLB || hostOf(k.URLA) == hostOf(k.URLB) {
				return nil, fail(errors.New("the two key URLs must be on two different hosts"))
			}
			if keys[k.Fpr] {
				return nil, fail(fmt.Errorf("key %s twice", k.Fpr))
			}
			keys[k.Fpr] = true
			p.Keys = append(p.Keys, k)
		case "src":
			if len(f) != 7 {
				return nil, fail(fmt.Errorf("src line wants 7 fields, has %d", len(f)))
			}
			s := SrcPin{Name: f[1], SHA256: f[2], Signer: f[3], URL: f[5], SigURL: f[6]}
			if f[4] != "-" {
				for _, fl := range strings.Split(f[4], ",") {
					switch fl {
					case "store":
						s.Store = true
					case "mirror":
						s.Mirror = true
					case "unxz":
						s.Unxz = true
					default:
						return nil, fail(fmt.Errorf("unknown flag %q", fl))
					}
				}
			}
			if s.Store == s.Mirror {
				return nil, fail(errors.New("exactly one of store and mirror"))
			}
			if err := errors.Join(validName(s.Name), validChecksum(s.SHA256), validFpr(s.Signer), validHTTPS(s.URL), validHTTPS(s.SigURL)); err != nil {
				return nil, fail(err)
			}
			if s.Name == pinsName || strings.HasSuffix(s.Name, ".sig") {
				return nil, fail(fmt.Errorf("name %q is reserved", s.Name))
			}
			if names[s.Name] {
				return nil, fail(fmt.Errorf("source %s twice", s.Name))
			}
			names[s.Name] = true
			p.Srcs = append(p.Srcs, s)
		default:
			return nil, fail(fmt.Errorf("unknown line type %q", f[0]))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, s := range p.Srcs {
		if s.Issuer != "" {
			continue // a sigstore source names an identity, not a key
		}
		if !keys[s.Signer] {
			return nil, fmt.Errorf("source %s: signer %s has no key line", s.Name, s.Signer)
		}
	}
	return p, nil
}

// parseSigstore reads one sigstore line. The bundle covers the published file
// itself, so there is no unxz flag.
func parseSigstore(f []string) (SrcPin, error) {
	if len(f) != 8 {
		return SrcPin{}, fmt.Errorf("sigstore line wants 8 fields, has %d", len(f))
	}
	s := SrcPin{Name: f[1], SHA256: f[2], Issuer: f[3], Identity: f[4], URL: f[6], SigURL: f[7]}
	switch f[5] {
	case "store":
		s.Store = true
	case "mirror":
		s.Mirror = true
	default:
		return SrcPin{}, fmt.Errorf("sigstore flag %q is neither store nor mirror", f[5])
	}
	if err := errors.Join(validName(s.Name), validChecksum(s.SHA256), validHTTPS(s.Issuer), validHTTPS(s.URL), validHTTPS(s.SigURL)); err != nil {
		return SrcPin{}, err
	}
	if s.Name == pinsName || strings.HasSuffix(s.Name, ".sig") {
		return SrcPin{}, fmt.Errorf("name %q is reserved", s.Name)
	}
	return s, nil
}

func hostOf(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// LoadKeys reads every *.asc under dir into one keyring.
func LoadKeys(dir string) (openpgp.EntityList, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.asc"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var all openpgp.EntityList
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		l, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		all = append(all, l...)
	}
	return all, nil
}

// legacyRing selects signing keys like EntityList, except that a key whose
// self-signature carries no key-flags subpacket (mpfr's 2000-era DSA key) is
// taken as usable for signing, as gpg does for such keys.
type legacyRing struct{ openpgp.EntityList }

func (r legacyRing) KeysByIdUsage(id uint64, usage byte) []openpgp.Key {
	var out []openpgp.Key
	for _, k := range r.KeysById(id) {
		if k.SelfSignature == nil {
			continue
		}
		if !k.SelfSignature.FlagsValid || k.SelfSignature.FlagSign {
			out = append(out, k)
		}
	}
	return out
}

// nowFn is the clock; tests move it.
var nowFn = time.Now

// VerifySig checks that sig is a valid detached OpenPGP signature of data by
// the key whose primary fingerprint is fpr. Key expiry is judged at the date of
// the signature, not today (see below); revocation always counts.
func VerifySig(keys openpgp.EntityList, fpr string, data io.Reader, sig []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(sig), []byte("-----BEGIN PGP")) {
		blk, err := armor.Decode(bytes.NewReader(sig))
		if err != nil {
			return fmt.Errorf("armored signature: %w", err)
		}
		if sig, err = io.ReadAll(io.LimitReader(blk.Body, maxSigBytes)); err != nil {
			return err
		}
	}
	// Exactly one packet: the expiry judged below must be that of the packet
	// the cryptographic check reads, not of a decoy placed first.
	pr := packet.NewReader(bytes.NewReader(sig))
	pkt, err := pr.Next()
	if err != nil {
		return fmt.Errorf("signature packet: %w", err)
	}
	s, ok := pkt.(*packet.Signature)
	if !ok {
		return fmt.Errorf("not a signature packet (%T)", pkt)
	}
	if _, err := pr.Next(); !errors.Is(err, io.EOF) {
		return errors.New("more than one packet in a detached signature")
	}
	if s.CreationTime.After(nowFn()) {
		return fmt.Errorf("signature created in the future (%s)", s.CreationTime.UTC().Format(time.RFC3339))
	}
	if s.SigLifetimeSecs != nil && *s.SigLifetimeSecs != 0 {
		return errors.New("signature carries its own expiry")
	}
	signer, err := openpgp.CheckDetachedSignature(legacyRing{keys}, data, bytes.NewReader(sig), nil)
	// go-crypto reports key and binding-signature expiry only AFTER the
	// cryptographic check succeeded (read.go checkMessageSignatureDetails: the
	// caller "may choose to ignore" these two). A release is signed once and
	// its key may have expired (the GNU keyring's mpc key did in 2015) or been
	// refreshed since; validWhenSigned judges the key at the signature's date.
	// Revocation and every other error stay fatal.
	if signer != nil && (errors.Is(err, pgperrors.ErrKeyExpired) || errors.Is(err, pgperrors.ErrSignatureExpired)) {
		err = nil
	}
	if err != nil {
		issuer := "unknown"
		if s.IssuerKeyId != nil {
			issuer = fmt.Sprintf("%016X", *s.IssuerKeyId)
		}
		return fmt.Errorf("signature (issuer %s): %w", issuer, err)
	}
	if got := hex.EncodeToString(signer.PrimaryKey.Fingerprint); got != fpr {
		return fmt.Errorf("signed by %s, pinned %s", got, fpr)
	}
	return validWhenSigned(signer, s)
}

// errKeyNotValid marks a cryptographically good signature by the pinned signer
// whose key was outside its validity period at the signature's date.
var errKeyNotValid = errors.New("was not valid when the signature was made")

// validWhenSigned refuses a signature dated outside the validity period of the
// key that made it or of its primary key, with errKeyNotValid. The date is the
// signer's own claim: a stolen expired key can still backdate, which only the
// pinned sha256 stops.
func validWhenSigned(signer *openpgp.Entity, s *packet.Signature) error {
	at := s.CreationTime
	self, _ := signer.PrimarySelfSignature()
	if signer.PrimaryKey.KeyExpired(self, at) {
		return fmt.Errorf("primary key %X %w (%s)", signer.PrimaryKey.Fingerprint, errKeyNotValid, at.UTC().Format(time.RFC3339))
	}
	for _, sub := range signer.Subkeys {
		// By key ID, as go-crypto selected the key: the issuer fingerprint
		// subpacket is not what it checked against.
		if sub.PublicKey.KeyId == *s.IssuerKeyId && sub.PublicKey.KeyExpired(sub.Sig, at) {
			return fmt.Errorf("subkey %X %w (%s)", sub.PublicKey.Fingerprint, errKeyNotValid, at.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// srcReader opens the bytes the signature covers: the file itself, or its
// xz-decompressed stream, bounded against a decompression bomb.
func (s SrcPin) reader(f io.Reader) (io.Reader, error) {
	if !s.Unxz {
		return f, nil
	}
	x, err := xz.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.Name, err)
	}
	return &strictLimit{r: x, n: maxUnxzBytes, what: s.Name}, nil
}

// strictLimit fails (not EOF) when the stream outgrows n: a truncated stream
// would verify as a different, shorter file.
type strictLimit struct {
	r    io.Reader
	n    int64
	what string
}

func (l *strictLimit) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if l.n < 0 {
		return 0, fmt.Errorf("%s: decompressed stream larger than %d bytes", l.what, int64(maxUnxzBytes))
	}
	return n, err
}

// checkFile hashes path against the pin and checks sig over it.
func checkFile(s SrcPin, path string, sig []byte, keys openpgp.EntityList) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != s.SHA256 {
		return fmt.Errorf("%s: sha256 %s, pinned %s", s.Name, got, s.SHA256)
	}
	if s.Issuer != "" {
		if s.keyless == nil {
			return fmt.Errorf("%s: this program does not verify sigstore bundles", s.Name)
		}
		if err := s.keyless(sig, s.SHA256, s.Issuer, s.Identity); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		return nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := s.reader(f)
	if err != nil {
		return err
	}
	// A mirror tarball's sha256 has a second, independent record: live-bootstrap's
	// own steps/*/sources. That is what vouches for it when the signer's key had
	// already expired (mpc-1.2.1, signed in 2020 with a key that expired in 2015).
	// Every other refusal stands, a bad signature included.
	if s.Mirror {
		if err := VerifySig(keys, s.Signer, data, sig); err != nil && !errors.Is(err, errKeyNotValid) {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		return nil
	}
	if err := VerifySig(keys, s.Signer, data, sig); err != nil {
		return fmt.Errorf("%s: %w", s.Name, err)
	}
	return nil
}

func httpGet(c *http.Client, u string, max int64, w io.Writer) error {
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if err != nil {
		return fmt.Errorf("GET %s: %w", u, err)
	}
	if n > max {
		return fmt.Errorf("GET %s: larger than %d bytes", u, max)
	}
	return nil
}

// NewClient is the HTTP client of the fetch steps: https only (a redirect to
// http is refused) and a deadline per request.
func NewClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to %s refused", req.URL.Scheme)
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// FetchSources downloads every tarball to be stored and every signature into
// out (absent or empty), verifying each against its pinned sha256 and signer.
// Mirror-held tarballs are read from mirrorDir and not copied. On a failure
// after out was accepted, out (which was absent or empty) is removed again; a
// refusal of out itself leaves whatever is there untouched.
func FetchSources(p *Pins, keys openpgp.EntityList, out, mirrorDir string, c *http.Client) error {
	if err := checkEmptyDir(out); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := fetchInto(p, keys, out, mirrorDir, c); err != nil {
		return errors.Join(err, os.RemoveAll(out))
	}
	return nil
}

func fetchInto(p *Pins, keys openpgp.EntityList, out, mirrorDir string, c *http.Client) error {
	for _, s := range p.Srcs {
		var sigb bytes.Buffer
		if err := httpGet(c, s.SigURL, maxSigBytes, &sigb); err != nil {
			return err
		}
		path := filepath.Join(mirrorDir, s.Name)
		if s.Store {
			tmp, err := os.CreateTemp(out, ".part-*")
			if err != nil {
				return err
			}
			path = tmp.Name()
			err = httpGet(c, s.URL, maxSrcBytes, tmp)
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				os.Remove(path)
				return err
			}
		} else if mirrorDir == "" {
			return fmt.Errorf("%s is mirror-held: --mirror-dir is required", s.Name)
		}
		if err := checkFile(s, path, sigb.Bytes(), keys); err != nil {
			if s.Store {
				os.Remove(path)
			}
			return err
		}
		if s.Store {
			if err := os.Rename(path, filepath.Join(out, s.Name)); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(out, s.SigName()), sigb.Bytes(), 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(out, pinsName), p.Raw, 0o644)
}

// VerifySources re-checks a directory FetchSources (or a pull) produced: the
// exact set of files, PINS byte-identical to the repository's pin list, every
// sha256 and signature.
func VerifySources(p *Pins, keys openpgp.EntityList, dir, mirrorDir string) error {
	want := map[string]bool{pinsName: true}
	for _, s := range p.Srcs {
		want[s.SigName()] = true
		if s.Store {
			want[s.Name] = true
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !want[e.Name()] || !e.Type().IsRegular() {
			return fmt.Errorf("unexpected entry %q in %s", e.Name(), dir)
		}
		delete(want, e.Name())
	}
	if len(want) > 0 {
		var miss []string
		for n := range want {
			miss = append(miss, n)
		}
		sort.Strings(miss)
		return fmt.Errorf("missing from %s: %s", dir, strings.Join(miss, ", "))
	}
	got, err := readBounded(filepath.Join(dir, pinsName), maxPinsBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, p.Raw) {
		return errors.New("PINS in the artifact differ from the committed pins: bump the artifact tag with the pins")
	}
	for _, s := range p.Srcs {
		sig, err := readBounded(filepath.Join(dir, s.SigName()), maxSigBytes)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, s.Name)
		if s.Mirror {
			if mirrorDir == "" {
				return fmt.Errorf("%s is mirror-held: --mirror-dir is required", s.Name)
			}
			path = filepath.Join(mirrorDir, s.Name)
		}
		if err := checkFile(s, path, sig, keys); err != nil {
			return err
		}
	}
	return nil
}

// readBounded reads a whole file of at most max bytes; a longer one is refused
// after max+1 bytes, whatever its size.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return b, nil
}

// FetchKey gets the key with primary fingerprint k.Fpr from both hosts and
// returns it armored. The primary key and every signing subkey the first host
// lists must also be listed by the second: two hosts that disagree on which
// keys sign are not an answer.
func FetchKey(k KeyPin, c *http.Client) ([]byte, error) {
	var ents [2]*openpgp.Entity
	for i, u := range []string{k.URLA, k.URLB} {
		var b bytes.Buffer
		if err := httpGet(c, u, maxKeyBytes, &b); err != nil {
			return nil, err
		}
		e, err := findEntity(b.Bytes(), k.Fpr)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", u, err)
		}
		ents[i] = e
	}
	if err := sameKeyState(ents[0], ents[1]); err != nil {
		return nil, fmt.Errorf("%s: hosts %s and %s diverge: %w", k.Fpr, k.URLA, k.URLB, err)
	}
	var out bytes.Buffer
	if err := armorEntity(&out, ents[0]); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// sameKeyState refuses two copies of one key that differ in what decides which
// signatures to trust: the set of signing subkeys, and the revocations of the
// primary key and of each subkey, and the key lifetime set on each shared
// identity and each signing subkey. Identities may differ (see below). Copy A is
// what gets written, so a key or subkey revocation only host B knows would be
// silently dropped; neither host is believed over the other.
func sameKeyState(a, b *openpgp.Entity) error {
	if len(a.Revocations) != len(b.Revocations) {
		return fmt.Errorf("primary key has %d revocation(s) on one host, %d on the other", len(a.Revocations), len(b.Revocations))
	}
	// Hosts do not list the same identities, nor the same identity revocations:
	// keys.openpgp.org drops the identities whose address is not verified (and
	// revoked ones), and an older keyring (gnu-keyring.gpg) may predate the
	// revocation of an obsolete address. An identity's revocation does not make
	// the key unusable (only the primary and subkey revocations, compared here,
	// do), so the sets and their revocations may differ. What go-crypto needs is
	// one valid identity, so the hosts must share at least one that neither has
	// revoked: then both copies are accepted through the same identity.
	live := false
	for name, ia := range a.Identities {
		if ib, ok := b.Identities[name]; ok && len(ia.Revocations) == 0 && len(ib.Revocations) == 0 {
			live = true
			// A stale copy carries an older self-signature, hence another expiry
			// (keyserver.ubuntu.com serves 35b17df5 as expired): two lifetimes for one
			// identity are two states of the key, not a difference to ignore.
			if x, y := lifetime(ia.SelfSignature), lifetime(ib.SelfSignature); x != y {
				return fmt.Errorf("identity %q: key lifetime %s on one host, %s on the other", name, x, y)
			}
		}
	}
	if !live {
		return errors.New("the hosts share no identity that neither has revoked")
	}
	type sub struct{ revs int }
	signing := func(e *openpgp.Entity) map[string]sub {
		m := map[string]sub{}
		for _, sk := range e.Subkeys {
			// As legacyRing: a subkey with no flags subpacket may sign too.
			if sk.Sig == nil || !sk.Sig.FlagsValid || sk.Sig.FlagSign {
				m[hex.EncodeToString(sk.PublicKey.Fingerprint)] = sub{len(sk.Revocations)}
			}
		}
		return m
	}
	have := map[string]bool{}
	for _, sk := range b.Subkeys {
		have[hex.EncodeToString(sk.PublicKey.Fingerprint)] = true
	}
	for _, sk := range a.Subkeys {
		if sk.Sig != nil && sk.Sig.FlagsValid && sk.Sig.FlagSign && !have[hex.EncodeToString(sk.PublicKey.Fingerprint)] {
			return fmt.Errorf("signing subkey %x is listed by one host only", sk.PublicKey.Fingerprint)
		}
	}
	sa, sb := signing(a), signing(b)
	for fp, x := range sa {
		if y, ok := sb[fp]; !ok || x != y {
			return fmt.Errorf("signing subkey %s differs between hosts (%d vs %d revocation(s))", fp, x.revs, y.revs)
		}
	}
	for fp := range sb {
		if _, ok := sa[fp]; !ok {
			return fmt.Errorf("signing subkey %s is listed by one host only", fp)
		}
	}
	// Both sets list the same subkeys now: a stale copy has another expiry.
	life := func(e *openpgp.Entity) map[string]string {
		m := map[string]string{}
		for _, sk := range e.Subkeys {
			m[hex.EncodeToString(sk.PublicKey.Fingerprint)] = lifetime(sk.Sig)
		}
		return m
	}
	lb := life(b)
	for fp, x := range life(a) {
		if _, signs := sa[fp]; signs && x != lb[fp] {
			return fmt.Errorf("signing subkey %s: key lifetime %s on one host, %s on the other", fp, x, lb[fp])
		}
	}
	return nil
}

// lifetime renders the key lifetime a self-signature sets, "none" for no expiry.
func lifetime(s *packet.Signature) string {
	// go-crypto reads an absent field and an explicit 0 alike: never expires.
	if s == nil || s.KeyLifetimeSecs == nil || *s.KeyLifetimeSecs == 0 {
		return "none"
	}
	return fmt.Sprintf("%ds", *s.KeyLifetimeSecs)
}

// Seams: tests make the library calls fail or answer what no input can make
// them answer, to hold the guards around them.
var (
	serializeEntity = func(e *openpgp.Entity, w io.Writer) error { return e.Serialize(w) }
	readKeyRing     = openpgp.ReadKeyRing
)

// armorEntity writes e's public key, armored, to out. It takes a writer so a
// test can make every write fail in turn.
func armorEntity(out io.Writer, e *openpgp.Entity) error {
	w, err := armor.Encode(out, openpgp.PublicKeyType, nil)
	if err != nil {
		return err
	}
	if err := serializeEntity(e, w); err != nil {
		return err
	}
	return w.Close()
}

// findEntity reads a binary or armored keyring and returns the entity whose
// primary fingerprint is fpr.
//
// The GNU keyring is one file of every maintainer's key, some of them
// malformed: the file is split into one packet group per primary key first,
// and only the wanted group has to parse.
func findEntity(b []byte, fpr string) (*openpgp.Entity, error) {
	// kernel.org's key files carry a plain-text listing before the armor.
	if i := bytes.Index(b, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")); i >= 0 {
		blk, err := armor.Decode(bytes.NewReader(b[i:]))
		if err != nil {
			return nil, err
		}
		if b, err = io.ReadAll(io.LimitReader(blk.Body, maxKeyBytes)); err != nil {
			return nil, err
		}
	}
	r := packet.NewOpaqueReader(bytes.NewReader(b))
	var group bytes.Buffer
	groups := 0
	flush := func() (*openpgp.Entity, error) {
		if group.Len() == 0 {
			return nil, nil
		}
		defer group.Reset()
		groups++
		// A group whose primary key cannot be read is not the wanted one.
		pkt, err := packet.Read(bytes.NewReader(group.Bytes()))
		pk, ok := pkt.(*packet.PublicKey)
		if err != nil || !ok || hex.EncodeToString(pk.Fingerprint) != fpr {
			return nil, nil
		}
		l, err := readKeyRing(bytes.NewReader(group.Bytes()))
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", fpr, err)
		}
		if len(l) != 1 {
			return nil, fmt.Errorf("key %s: %d entities in its packet group", fpr, len(l))
		}
		return l[0], nil
	}
	for {
		op, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if op.Tag == 6 { // public key: a new primary key starts a group
			if e, err := flush(); e != nil || err != nil {
				return e, err
			}
		}
		_ = op.Serialize(&group) // a bytes.Buffer write never fails
	}
	if e, err := flush(); e != nil || err != nil {
		return e, err
	}
	return nil, fmt.Errorf("no key %s among %d", fpr, groups)
}

// WriteKeys fetches every pinned key and writes <fpr>.asc into dir.
func WriteKeys(p *Pins, dir string, c *http.Client) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, k := range p.Keys {
		b, err := FetchKey(k, c)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, k.Fpr+".asc"), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}
