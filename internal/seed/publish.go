package seed

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/go-attest/sign"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	// PayloadMediaType is the media type of the single layer of a seed image.
	PayloadMediaType = "application/vnd.go-zpkg.seed.layer.v1.tar"
	// CosignSigAnnotation carries a cosign-style signature on the signature layer.
	CosignSigAnnotation = "dev.cosignproject.cosign/signature"
	// SimpleSigningMediaType is the media type of a cosign simple-signing payload.
	SimpleSigningMediaType = "application/vnd.dev.cosign.simplesigning.v1+json"
	// DSSEMediaType is the media type of a DSSE envelope layer.
	DSSEMediaType = "application/vnd.dsse.envelope.v1+json"
	// InTotoPayloadType is the DSSE payloadType of an in-toto statement.
	InTotoPayloadType = "application/vnd.in-toto+json"
	// InTotoStatementType is the _type of an in-toto v1 statement.
	InTotoStatementType = "https://in-toto.io/Statement/v1"
	// SLSAPredicateType is the predicateType of a SLSA provenance v1 statement.
	SLSAPredicateType = "https://slsa.dev/provenance/v1"
	// SourceAnnotation links a package to its repository on ghcr.io.
	SourceAnnotation = "org.opencontainers.image.source"
)

// maxTarEntry bounds one file of a payload; a variable only so a test can lower it.
var maxTarEntry int64 = 8 << 30

// readlink is os.Readlink; a variable only so a test can make it fail, which a
// real symlink never does.
var readlink = os.Readlink

// openFile is a test seam so a read failure can be injected.
var openFile = func(p string) (io.ReadCloser, error) { return os.Open(p) }

// ErrNoKey is returned, before any network call, when no signing key is given.
var ErrNoKey = errors.New("no signing key: refusing to publish unsigned")

// LoadKey parses the signing key. An empty or unparsable key is ErrNoKey-wrapped:
// publishing is fail-closed.
func LoadKey(s string) (*sign.Keypair, error) {
	return LoadPinnedKey(s, "")
}

// TrustedPublicKey is the public half of the go-zpkg production signing key.
// It is public by nature: consumers verify with it, and publishing refuses a
// secret whose public half is any other.
const TrustedPublicKey = "RWThxRI20GKw0BWqZHXpqJ/Wo2nX8ntSLIrXIFwK/FKm9F/vSE6Bl+mU"

// LoadPinnedKey is LoadKey plus two checks LoadSecretKey does not make: the
// public half stored in the secret must be the one derived from its seed (else
// every signature is unverifiable), and, when pin is not empty, must equal pin.
func LoadPinnedKey(s, pin string) (*sign.Keypair, error) {
	kp, err := sign.LoadSecretKey(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoKey, err)
	}
	// LoadSecretKey accepts exactly 8+64 bytes, so Private is a full key here.
	derived := ed25519.NewKeyFromSeed(kp.Private.Seed()).Public().(ed25519.PublicKey)
	if !bytes.Equal(derived, kp.Public) {
		return nil, fmt.Errorf("%w: the public half does not match the secret", ErrNoKey)
	}
	if pin != "" && kp.PublicKeyString() != pin {
		return nil, fmt.Errorf("%w: the public key %s is not the trusted %s", ErrNoKey, kp.PublicKeyString(), pin)
	}
	return kp, nil
}

// impossible unwraps a value whose error the construction rules out (static
// in-memory layers, a digest of an image already pushed). A failure there is a
// bug in this program, not an input to refuse, so it stops loudly.
func impossible[T any](v T, err error) T {
	if err != nil {
		panic("seed: impossible error: " + err.Error())
	}
	return v
}

// modeMask is the permission bits a layer never records. Settled by measuring
// the published seed0 layer (see README, "Replaying a pass").
const modeMask = 0o020

// TarDir writes a reproducible tar of the regular files and directories under
// dir: sorted, mtime 0, uid/gid 0, no names. Symlinks and special files are
// refused except symlinks, which are kept as links (the rootfs holds many).
func TarDir(w io.Writer, dir string) error {
	type node struct {
		path string
		fi   fs.FileInfo
	}
	var nodes []node
	err := filepath.Walk(dir, func(p string, fi fs.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if p != dir {
			nodes = append(nodes, node{p, fi})
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(nodes) == 0 {
		// An empty or symlinked root would otherwise sign an empty layer.
		return fmt.Errorf("%s: nothing to archive", dir)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].path < nodes[j].path })
	tw := tar.NewWriter(w)
	for _, n := range nodes {
		p, fi := n.path, n.fi
		// Every p lies under dir, so Rel cannot fail.
		rel, _ := filepath.Rel(dir, p)
		h := &tar.Header{Name: filepath.ToSlash(rel), Mode: tarMode(fi.Mode()), Format: tar.FormatPAX}
		switch {
		case fi.IsDir():
			h.Typeflag = tar.TypeDir
			h.Name += "/"
		case fi.Mode()&os.ModeSymlink != 0:
			t, err := readlink(p)
			if err != nil {
				return err
			}
			h.Typeflag, h.Linkname = tar.TypeSymlink, t
		case fi.Mode().IsRegular():
			if fi.Size() > maxTarEntry {
				return fmt.Errorf("%s: %d bytes exceeds the %d bound", p, fi.Size(), maxTarEntry)
			}
			h.Typeflag, h.Size = tar.TypeReg, fi.Size()
		default:
			return fmt.Errorf("%s: special file refused", p)
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			f, err := openFile(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

// tarMode is the permission bits plus setuid, setgid and sticky, which Perm()
// alone drops.
//
// Group-write is cleared: the build runs under the builder's umask, 002 on a
// developer machine and 022 on a CI runner, and a layer must not depend on which.
func tarMode(m fs.FileMode) int64 {
	b := int64(m.Perm())
	if m&fs.ModeSymlink != 0 {
		// Linux makes every symlink 0777; macOS applies the umask to it. Record
		// the Linux value so the layer does not depend on the host.
		return 0o777
	}
	b &^= modeMask
	if m&fs.ModeSetuid != 0 {
		b |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		b |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		b |= 0o1000
	}
	return b
}

// Target is where and how to publish.
type Target struct {
	PublicKey string // when set, the secret key must have exactly this public half
	Ref       string // registry/repo:tag
	Source    string // value of the org.opencontainers.image.source annotation
	// NoOverwrite refuses, before anything is pushed, when Ref already exists
	// (ErrTagExists); a registry that cannot say refuses too.
	NoOverwrite bool
	// NoReplace refuses, before anything is pushed, when Ref already names
	// another digest (ErrTagDiffers); a registry that cannot say refuses too.
	// The same digest goes through, so a rerun of a reproducible build passes.
	NoReplace bool
	// Platform, when set, is written in the image config as "linux/<arch>".
	// It describes the content; it does not make the image runnable, since the
	// layer keeps PayloadMediaType. Empty leaves the config without one, which
	// keeps the digest of the images published so far.
	Platform string
	Remote   []remote.Option
}

// ErrPlatform refuses a Platform that no seed is built for.
var ErrPlatform = errors.New("platform must be empty, linux/amd64 or linux/arm64")

// withPlatform records platform in the image config.
func withPlatform(img v1.Image, platform string) v1.Image {
	if platform == "" {
		return img
	}
	// The config of an image built in memory from empty.Image cannot fail to
	// read or to replace.
	cf := impossible(img.ConfigFile()).DeepCopy()
	cf.OS, cf.Architecture, _ = strings.Cut(platform, "/")
	return impossible(mutate.ConfigFile(img, cf))
}

// DefaultAuth reads OCI_USERNAME / OCI_PASSWORD (set only on the publishing
// step). With none, the anonymous or keychain default applies.
func DefaultAuth(getenv func(string) string) []remote.Option {
	u, p := getenv("OCI_USERNAME"), getenv("OCI_PASSWORD")
	if u == "" || p == "" {
		return nil
	}
	return []remote.Option{remote.WithAuth(&authn.Basic{Username: u, Password: p})}
}

// Published is the result of a publish.
type Published struct {
	Digest       string // sha256:<hex> of the image manifest
	SignatureRef string
	AttestRef    string
}

// Publish pushes payload (a tar stream in a file) as a one-layer image, then a
// cosign-style signature and, when predicate is non-nil, a DSSE-signed in-toto
// attestation, added beside those the digest already has. The key is checked
// first: with none, nothing touches the network.
func Publish(t Target, payloadFile string, predicate map[string]any, keyText string) (Published, error) {
	kp, err := LoadPinnedKey(keyText, t.PublicKey)
	if err != nil {
		return Published{}, err
	}
	ref, err := name.ParseReference(t.Ref)
	if err != nil {
		return Published{}, fmt.Errorf("reference %q: %w", t.Ref, err)
	}
	tag, ok := ref.(name.Tag)
	if !ok {
		return Published{}, fmt.Errorf("reference %q must carry a tag", t.Ref)
	}
	switch t.Platform {
	case "", "linux/amd64", "linux/arm64":
	default:
		return Published{}, fmt.Errorf("%q: %w", t.Platform, ErrPlatform)
	}
	if t.NoOverwrite {
		if _, exists, err := resolveTag(tag, t.Remote); err != nil {
			return Published{}, err
		} else if exists {
			return Published{}, fmt.Errorf("%s: %w", t.Ref, ErrTagExists)
		}
	}
	layer, err := tarLayer(payloadFile)
	if err != nil {
		return Published{}, err
	}
	// tarball.LayerFromFile measured the layer eagerly, so appending it cannot fail.
	img := impossible(mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1), layer))
	img = mutate.ConfigMediaType(withPlatform(img, t.Platform), "application/vnd.oci.image.config.v1+json")
	if t.Source != "" {
		img = mutate.Annotations(img, map[string]string{SourceAnnotation: t.Source}).(v1.Image)
	}
	dg := impossible(img.Digest()) // the layer was measured above
	repo := ref.Context()
	out := Published{Digest: dg.String()}
	if t.NoReplace {
		have, exists, err := resolveTag(tag, t.Remote)
		if err != nil {
			return Published{}, err
		}
		if exists && have != dg {
			return Published{}, fmt.Errorf("%s: %w: it is %s, this build is %s", t.Ref, ErrTagDiffers, have, dg)
		}
	}

	// Everything is built before the first request, so a predicate that cannot
	// be serialised refuses with nothing pushed.
	var env []byte
	if predicate != nil {
		env, err = Envelope(kp, repo.Name(), dg, predicate)
		if err != nil {
			return Published{}, err
		}
		// A later publish of this digest could not read it back.
		if int64(len(env)) > maxAttLayer {
			return Published{}, fmt.Errorf("attestation of %d bytes exceeds the %d bound", len(env), maxAttLayer)
		}
	}

	// The image goes in by digest: the tag, which consumers resolve, moves only
	// after the signature and the attestation are in place, so a failure leaves
	// no unsigned tagged image and never moves a tag already signed.
	if err := remote.Write(repo.Digest(dg.String()), img, t.Remote...); err != nil {
		return Published{}, fmt.Errorf("push %s: %w", t.Ref, err)
	}

	// Cosign-style signature: tag sha256-<hex>.sig.
	payload := impossible(sign.SimpleSigningPayload(repo.Name(), dg.String()))
	sigLayer := static.NewLayer(payload, types.MediaType(SimpleSigningMediaType))
	sigImg := impossible(mutate.Append(empty.Image, mutate.Addendum{
		Layer:       sigLayer,
		Annotations: map[string]string{CosignSigAnnotation: kp.SignPayload(payload)},
	}))
	sigTag := repo.Tag(strings.Replace(dg.String(), ":", "-", 1) + ".sig")
	if err := remote.Write(sigTag, sigImg, t.Remote...); err != nil {
		return Published{}, fmt.Errorf("push signature: %w", err)
	}
	out.SignatureRef = sigTag.String()

	if env != nil {
		attTag := repo.Tag(strings.Replace(dg.String(), ":", "-", 1) + ".att")
		if err := appendAttestation(attTag, env, t.Remote); err != nil {
			return Published{}, fmt.Errorf("push attestation: %w", err)
		}
		out.AttestRef = attTag.String()
	}
	// Last: the tag.
	if err := remote.Tag(tag, img, t.Remote...); err != nil {
		return Published{}, fmt.Errorf("tag %s: %w", t.Ref, err)
	}
	return out, nil
}

func tarLayer(path string) (v1.Layer, error) {
	return tarball.LayerFromFile(path, tarball.WithMediaType(types.MediaType(PayloadMediaType)))
}

// PAE is the DSSE pre-authentication encoding of a payload type and body.
func PAE(payloadType string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(body), body))
}

// Envelope builds the DSSE envelope of an in-toto statement whose subject is
// the image manifest dg of repo, signed with kp.
func Envelope(kp *sign.Keypair, repo string, dg v1.Hash, predicate map[string]any) ([]byte, error) {
	if dg.Algorithm != "sha256" {
		return nil, fmt.Errorf("digest algorithm %q: only sha256 is supported", dg.Algorithm)
	}
	st := map[string]any{
		"_type":         InTotoStatementType,
		"subject":       []map[string]any{{"name": repo, "digest": map[string]string{"sha256": dg.Hex}}},
		"predicateType": SLSAPredicateType,
		"predicate":     predicate,
	}
	body, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	sig := kp.SignBlob(PAE(InTotoPayloadType, body))
	var buf bytes.Buffer
	err = json.NewEncoder(&buf).Encode(map[string]any{
		"payloadType": InTotoPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(body),
		"signatures":  []map[string]string{{"sig": sig}},
	})
	return buf.Bytes(), err
}
