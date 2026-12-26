package seed

import (
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Several passes can publish the same image digest (the fixed point: seed2 ==
// seed3), so the attestation manifest at sha256-<hex>.att holds one layer per
// statement (cosign's ATTESTATION_SPEC) and a publish appends to it.

// Bounds on an attestation manifest, what is read back from the registry and
// what is written to it; variables only so a test can lower them.
var (
	maxAttLayers         = 64
	maxAttLayer    int64 = 1 << 20
	maxAttManifest       = 1 << 20
)

// imageOf is a variable only so a test can make it fail.
var imageOf = (*remote.Descriptor).Image

// readAttestations returns the layers, with their annotations, of the
// attestation manifest at tag. A 404 is an empty list; every other failure is
// an error, because a registry that cannot answer has not said there is nothing
// to keep. The layers are not verified here: they are carried over as they are,
// and it is the reader of an attestation that checks signatures.
func readAttestations(tag name.Tag, opts []remote.Option) ([]mutate.Addendum, error) {
	d, err := remote.Get(tag, opts...)
	if err != nil {
		var te *transport.Error
		if errors.As(err, &te) && te.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", tag, err)
	}
	if !d.MediaType.IsImage() {
		return nil, fmt.Errorf("%s: %q is not an image manifest", tag, d.MediaType)
	}
	if len(d.Manifest) > maxAttManifest {
		return nil, fmt.Errorf("%s: manifest of %d bytes exceeds the %d bound", tag, len(d.Manifest), maxAttManifest)
	}
	img, err := imageOf(d)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tag, err)
	}
	// Parses the bytes just bounded: nothing else is fetched here.
	m, err := img.Manifest()
	if err != nil {
		return nil, fmt.Errorf("%s: manifest: %w", tag, err)
	}
	if len(m.Layers) > maxAttLayers {
		return nil, fmt.Errorf("%s: %d layers exceeds the %d bound", tag, len(m.Layers), maxAttLayers)
	}
	var out []mutate.Addendum
	for _, l := range m.Layers {
		b, err := readBlob(tag.Context(), l, opts)
		if err != nil {
			return nil, fmt.Errorf("%s: layer %s: %w", tag, l.Digest, err)
		}
		out = append(out, mutate.Addendum{Layer: static.NewLayer(b, l.MediaType), Annotations: l.Annotations})
	}
	return out, nil
}

// readBlob reads the blob l names, at most maxAttLayer bytes of it. The
// registry library checks the digest at end of stream.
func readBlob(repo name.Repository, l v1.Descriptor, opts []remote.Option) ([]byte, error) {
	if l.Size > maxAttLayer {
		return nil, fmt.Errorf("%d bytes exceeds the %d bound", l.Size, maxAttLayer)
	}
	layer, err := remote.Layer(repo.Digest(l.Digest.String()), opts...)
	if err != nil {
		return nil, err
	}
	rc, err := layer.Compressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	// The size above is only what the manifest claims: bound the stream too.
	b, err := io.ReadAll(io.LimitReader(rc, maxAttLayer+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != l.Size {
		return nil, fmt.Errorf("read %d bytes, the manifest says %d", len(b), l.Size)
	}
	return b, nil
}

// appendAttestation adds env to the attestations at tag, keeping every layer
// already there. An envelope that is already there is not pushed again. A
// registry has no compare-and-swap: two publishes of one digest running at the
// same moment can still lose a layer, so the passes that share one run in turn.
func appendAttestation(tag name.Tag, env []byte, opts []remote.Option) error {
	layers, err := readAttestations(tag, opts)
	if err != nil {
		return err
	}
	add := static.NewLayer(env, types.MediaType(DSSEMediaType))
	want := impossible(add.Digest()) // static layer
	for _, l := range layers {
		if impossible(l.Layer.Digest()) == want {
			return nil
		}
	}
	if len(layers) >= maxAttLayers {
		return fmt.Errorf("%s: already %d attestations, the bound", tag, len(layers))
	}
	img := impossible(mutate.Append(empty.Image, append(layers, mutate.Addendum{Layer: add})...))
	return remote.Write(tag, img, opts...)
}
