package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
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
	if pin == "" {
		return PulledMirror{}, errors.New("no trusted public key: refusing to pull unverified")
	}
	_, pub, err := sign.ParsePublicKey(pin)
	if err != nil {
		return PulledMirror{}, fmt.Errorf("trusted public key: %w", err)
	}
	parsed, err := name.ParseReference(ref)
	if err != nil {
		return PulledMirror{}, fmt.Errorf("reference %q: %w", ref, err)
	}
	tag, ok := parsed.(name.Tag)
	if !ok {
		return PulledMirror{}, fmt.Errorf("reference %q must carry a tag", ref)
	}
	if ents, err := os.ReadDir(dir); err == nil && len(ents) > 0 {
		return PulledMirror{}, fmt.Errorf("%s is not empty", dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return PulledMirror{}, err
	}

	dg, exists, err := resolveTag(tag, opts)
	if err != nil {
		return PulledMirror{}, err
	}
	if !exists {
		return PulledMirror{}, fmt.Errorf("%s: %w", ref, ErrTagAbsent)
	}
	repo := tag.Context()
	// By digest, so the image verified is the image read, whatever the tag does next.
	img, err := remote.Image(repo.Digest(dg.String()), opts...)
	if err != nil {
		return PulledMirror{}, fmt.Errorf("fetch %s@%s: %w", repo, dg, err)
	}
	if err := verifySignature(repo, dg, pub, opts); err != nil {
		return PulledMirror{}, err
	}
	m, err := img.Manifest()
	if err != nil {
		return PulledMirror{}, err
	}
	if len(m.Layers) != 1 || string(m.Layers[0].MediaType) != PayloadMediaType {
		return PulledMirror{}, fmt.Errorf("%s@%s: want exactly one %s layer", repo, dg, PayloadMediaType)
	}
	layers, err := img.Layers()
	if err != nil || len(layers) != 1 {
		return PulledMirror{}, fmt.Errorf("%s@%s: layers: %v", repo, dg, err)
	}
	rc, err := layers[0].Uncompressed()
	if err != nil {
		return PulledMirror{}, fmt.Errorf("%s@%s: %w", repo, dg, err)
	}
	defer rc.Close()

	_, statErr := os.Stat(dir)
	created := errors.Is(statErr, os.ErrNotExist)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return PulledMirror{}, err
	}
	// The layer's digest is checked only when its stream is read to the end, and
	// a tar reader stops at its own trailer: drain, and treat a mismatch as fatal.
	err = extractFlat(rc, dir)
	if err == nil {
		if _, derr := io.Copy(io.Discard, rc); derr != nil {
			err = fmt.Errorf("layer: %w", derr)
		}
	}
	if err != nil {
		if created {
			os.RemoveAll(dir)
		} else {
			clearDir(dir)
		}
		return PulledMirror{}, fmt.Errorf("%s@%s: %w", repo, dg, err)
	}
	return PulledMirror{Repo: repo.Name(), Digest: dg.String()}, nil
}

// clearDir removes the entries of dir, leaving dir itself.
func clearDir(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		os.RemoveAll(filepath.Join(dir, e.Name()))
	}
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
	sm, err := sigImg.Manifest()
	if err != nil {
		return fmt.Errorf("signature %s: %w", sigTag, err)
	}
	if len(sm.Layers) != 1 || string(sm.Layers[0].MediaType) != SimpleSigningMediaType {
		return fmt.Errorf("signature %s: want exactly one %s layer", sigTag, SimpleSigningMediaType)
	}
	sigb64 := sm.Layers[0].Annotations[CosignSigAnnotation]
	if sigb64 == "" {
		return fmt.Errorf("signature %s: no %s annotation", sigTag, CosignSigAnnotation)
	}
	ls, err := sigImg.Layers()
	if err != nil || len(ls) != 1 {
		return fmt.Errorf("signature %s: layers: %v", sigTag, err)
	}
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
	want, err := sign.SimpleSigningPayload(repo.Name(), dg.String())
	if err != nil {
		return err
	}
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
