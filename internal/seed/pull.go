package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// ErrTagAbsent is returned by PullMirror when the registry answers, definitively,
// that the tag does not exist. It is the only condition on which a caller may
// go to the upstream sources; every other failure is a refusal.
var ErrTagAbsent = errors.New("tag absent from the registry")

// ErrTagExists is returned by Publish when NoOverwrite is set and the tag is
// already there: a published mirror tag is immutable.
var ErrTagExists = errors.New("tag already exists: refusing to overwrite an immutable tag")

// ErrTagDiffers is returned by Publish when NoReplace is set and the tag
// already names another digest.
var ErrTagDiffers = errors.New("tag already names another digest: refusing to replace it")

// Bounds on what a pulled mirror may hold; variables only so a test can lower them.
var (
	maxPullEntry int64 = 2 << 30
	maxPullTotal int64 = 16 << 30
	maxPullFiles       = 4096
)

// resolveTag asks the registry for the digest of tag. A 404 is reported as
// (zero, false, nil); any other failure, including 401 and 403, is an error,
// because a registry that cannot answer has not said the tag is absent.
func resolveTag(tag name.Tag, opts []remote.Option) (v1.Hash, bool, error) {
	d, err := remote.Head(tag, opts...)
	if err == nil {
		return d.Digest, true, nil
	}
	var te *transport.Error
	if errors.As(err, &te) && te.StatusCode == http.StatusNotFound {
		return v1.Hash{}, false, nil
	}
	return v1.Hash{}, false, fmt.Errorf("resolve %s: %w", tag, err)
}

// PulledMirror is the result of a successful PullMirror.
type PulledMirror struct {
	Repo   string // registry/repo, without the tag
	Digest string // sha256:<hex> of the image manifest, whose signature was verified
}

// PullMirror fetches the flat distfile mirror published under ref into dir and
// returns only when the image's cosign-style signature verifies under pin and
// every layer byte matched its digest. dir must be absent or empty. When the
// tag does not exist it returns ErrTagAbsent and touches nothing; on any other
// failure it removes what it wrote. It never reads from upstream.
//
// The caller must still check the files against live-bootstrap's checksums
// (VerifyMirror): the signature says who published, not that the content is right.
func PullMirror(ref, pin, dir string, opts []remote.Option) (PulledMirror, error) {
	tag, pub, err := parseTrusted(ref, pin)
	if err != nil {
		return PulledMirror{}, err
	}
	if err := checkEmptyDir(dir); err != nil {
		return PulledMirror{}, err
	}
	l, err := openLayer(tag, pub, "", opts)
	if err != nil {
		return PulledMirror{}, err
	}
	defer l.rc.Close()
	repo, dg := l.repo, l.dg

	_, statErr := os.Stat(dir)
	created := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return PulledMirror{}, err
	}
	// The layer's digest is checked only when its stream is read to the end, and
	// a tar reader stops at its own trailer: drain, and treat a mismatch as fatal.
	err = extractFlat(l.rc, dir)
	if err == nil {
		err = drainLayer(l.rc)
	}
	if err != nil {
		err = errors.Join(err, discard(dir, created))
		return PulledMirror{}, fmt.Errorf("%s@%s: %w", repo, dg, err)
	}
	return PulledMirror{Repo: repo.Name(), Digest: dg.String()}, nil
}

// maxTrailer bounds what a layer may hold after the tar's own end marker (the
// writer pads at most a record); a variable only so a test can lower it.
var maxTrailer int64 = 1 << 20

// ErrTrailer is returned when a layer carries more than maxTrailer bytes after
// the end of its tar.
var ErrTrailer = errors.New("layer holds data after the end of its tar")

// drainLayer reads the rest of a layer after its tar has ended, so that the
// registry library can check the digest at end of stream, but not without
// bound: a layer is a tar, and what follows it is at most padding.
func drainLayer(rc io.Reader) error {
	n, err := io.Copy(io.Discard, io.LimitReader(rc, maxTrailer+1))
	if err != nil {
		return fmt.Errorf("layer: %w", err)
	}
	if n > maxTrailer {
		return fmt.Errorf("layer: %w (more than %d bytes)", ErrTrailer, maxTrailer)
	}
	return nil
}

// parseTrusted checks the pin and parses ref, which must carry a tag.
func parseTrusted(ref, pin string) (name.Tag, []byte, error) {
	if pin == "" {
		return name.Tag{}, nil, errors.New("no trusted public key: refusing to pull unverified")
	}
	_, pub, err := sign.ParsePublicKey(pin)
	if err != nil {
		return name.Tag{}, nil, fmt.Errorf("trusted public key: %w", err)
	}
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return name.Tag{}, nil, fmt.Errorf("reference %q: %w", ref, err)
	}
	tag, ok := parsed.(name.Tag)
	if !ok {
		return name.Tag{}, nil, fmt.Errorf("reference %q must carry a tag", ref)
	}
	return tag, pub, nil
}

// checkEmptyDir refuses a directory that holds anything; an absent one is fine.
func checkEmptyDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err == nil && len(ents) > 0 {
		return fmt.Errorf("%s is not empty", dir)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// openedLayer is the single layer of a seed image whose signature verified.
type openedLayer struct {
	repo name.Repository
	dg   v1.Hash // of the image manifest
	rc   io.ReadCloser
}

// openLayer resolves tag, fetches the image by digest, verifies its signature
// under pub and opens its one payload layer. When expect is not empty the tag
// must resolve to exactly that digest. The layer's own digest is only checked at
// the end of the stream. A manifest the registry served that does not parse is
// an error, never a panic.
func openLayer(tag name.Tag, pub []byte, expect string, opts []remote.Option) (*openedLayer, error) {
	dg, exists, err := resolveTag(tag, opts)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%s: %w", tag, ErrTagAbsent)
	}
	if expect != "" && dg.String() != expect {
		return nil, fmt.Errorf("%s resolves to %s, not the expected %s", tag, dg, expect)
	}
	repo := tag.Context()
	// By digest, so the image verified is the image read, whatever the tag does next.
	img, err := remote.Image(repo.Digest(dg.String()), opts...)
	if err != nil {
		return nil, fmt.Errorf("fetch %s@%s: %w", repo, dg, err)
	}
	// Parsed before the signature is read, only so that a manifest that is not
	// one is refused by name; nothing of it is trusted until the signature holds.
	m, err := img.Manifest()
	if err != nil {
		return nil, fmt.Errorf("%s@%s: manifest: %w", repo, dg, err)
	}
	if err := verifySignature(repo, dg, pub, opts); err != nil {
		return nil, err
	}
	if len(m.Layers) != 1 || string(m.Layers[0].MediaType) != PayloadMediaType {
		return nil, fmt.Errorf("%s@%s: want exactly one %s layer", repo, dg, PayloadMediaType)
	}
	// Layers derives from the manifest just checked to hold one layer.
	layers := impossible(img.Layers())
	rc, err := layers[0].Uncompressed()
	if err != nil {
		return nil, fmt.Errorf("%s@%s: %w", repo, dg, err)
	}
	return &openedLayer{repo: repo, dg: dg, rc: rc}, nil
}

// removeAllFn is os.RemoveAll; a variable so a test can make the cleanup fail.
var removeAllFn = os.RemoveAll

// discard removes what a failed pull wrote into dir: dir itself when the pull
// created it, else only its entries. A tampered stream can leave a directory
// that is not writable (mode 0500) with files inside, which RemoveAll cannot
// delete, so every directory below dir is made writable first. A failure to
// remove is returned, never dropped: unverified bytes must not stay unannounced.
func discard(dir string, created bool) error {
	var errs []error
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			// Best effort: a directory that cannot be opened is reported by the removal below.
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	if created {
		if err := removeAllFn(dir); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := removeAllFn(filepath.Join(dir, e.Name())); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// verifySignature reads the cosign-style signature of the image dg of repo and
// checks both that it verifies under pub and that the payload it signs is
// exactly the simple-signing payload of repo and dg, so a valid signature over
// another image cannot be replayed here.
func verifySignature(repo name.Repository, dg v1.Hash, pub []byte, opts []remote.Option) error {
	sigTag := repo.Tag(strings.Replace(dg.String(), ":", "-", 1) + ".sig")
	sigImg, err := remote.Image(sigTag, opts...)
	if err != nil {
		return fmt.Errorf("signature %s: %w", sigTag, err)
	}
	// remote.Image does not parse the manifest: a malformed one is served data.
	sm, err := sigImg.Manifest()
	if err != nil {
		return fmt.Errorf("signature %s: manifest: %w", sigTag, err)
	}
	if len(sm.Layers) != 1 || string(sm.Layers[0].MediaType) != SimpleSigningMediaType {
		return fmt.Errorf("signature %s: want exactly one %s layer", sigTag, SimpleSigningMediaType)
	}
	sigb64 := sm.Layers[0].Annotations[CosignSigAnnotation]
	if sigb64 == "" {
		return fmt.Errorf("signature %s: no %s annotation", sigTag, CosignSigAnnotation)
	}
	// Layers derives from the manifest just checked to hold one layer.
	ls := impossible(sigImg.Layers())
	rc, err := ls[0].Uncompressed()
	if err != nil {
		return fmt.Errorf("signature %s: %w", sigTag, err)
	}
	defer rc.Close()
	payload, err := io.ReadAll(io.LimitReader(rc, 1<<20))
	if err != nil {
		return fmt.Errorf("signature %s: %w", sigTag, err)
	}
	if err := sign.VerifyBlob(payload, sigb64, pub); err != nil {
		return fmt.Errorf("signature %s does not verify under the trusted key: %w", sigTag, err)
	}
	want := impossible(sign.SimpleSigningPayload(repo.Name(), dg.String()))
	if !bytes.Equal(payload, want) {
		return fmt.Errorf("signature %s signs another image than %s@%s", sigTag, repo.Name(), dg)
	}
	return nil
}

// extractFlat unpacks a flat tar of regular files into dir. Directories,
// links, special files, nested or odd names, duplicates and oversized content
// are refused: a mirror is a flat directory of distfiles and nothing else.
func extractFlat(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	seen := map[string]bool{}
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		n := h.Name
		switch {
		case h.Typeflag != tar.TypeReg:
			return fmt.Errorf("tar entry %q: only regular files are allowed (type %q)", n, h.Typeflag)
		case n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\\x00"):
			return fmt.Errorf("tar entry %q: not a flat file name", n)
		case seen[n]:
			return fmt.Errorf("tar entry %q: duplicate", n)
		case h.Size < 0 || h.Size > maxPullEntry:
			return fmt.Errorf("tar entry %q: %d bytes exceeds the %d bound", n, h.Size, maxPullEntry)
		case len(seen) >= maxPullFiles:
			return fmt.Errorf("more than %d files", maxPullFiles)
		}
		total += h.Size
		if total > maxPullTotal {
			return fmt.Errorf("more than %d bytes", maxPullTotal)
		}
		seen[n] = true
		// O_EXCL: never write through a name that already exists.
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("tar entry %q: %w", n, err)
		}
	}
	if len(seen) == 0 {
		return errors.New("tar: no files")
	}
	return nil
}
