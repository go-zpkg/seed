package seed

import (
	"fmt"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// ociPlatform is the os and architecture an image index names for a zpkg
// platform such as linux/x86-64.
func ociPlatform(platform string) (osn, arch string, err error) {
	switch platform {
	case "linux/x86-64":
		return "linux", "amd64", nil
	case "linux/aarch64":
		return "linux", "arm64", nil
	}
	return "", "", fmt.Errorf("platform %q is neither linux/x86-64 nor linux/aarch64", platform)
}

// CheckPublished asks the registry (oci://host/path) what it serves for p and
// refuses unless an artifact of that project, version and platform has the
// digest of p as its layer.
//
// The digest is taken when the directory is listed, and the publisher opens the
// file again after that: without this question a file changed in between would be
// signed under one digest and locked under another.
//
// zpkb tags an artifact <version>, or <version>-h<build identity>; a version
// published from an earlier image keeps its own tag, so every one is looked at.
// What it does not see: on a second run, an earlier tag that already holds the
// digest answers for the tag just written. seed.lock stays true then, since it
// names the digest and never the tag.
func CheckPublished(registry, platform string, p PackFile, opts ...remote.Option) error {
	osn, arch, err := ociPlatform(platform)
	if err != nil {
		return err
	}
	repo, err := name.NewRepository(strings.TrimPrefix(registry, "oci://") + "/" + p.Project)
	if err != nil {
		return err
	}
	tags, err := remote.List(repo, opts...)
	if err != nil {
		return fmt.Errorf("list the tags of %s: %w", repo, err)
	}
	var served []string
	for _, t := range tags {
		if t != p.Version && !strings.HasPrefix(t, p.Version+"-h") {
			continue
		}
		// <tag>--<os>-<arch> is one platform's manifest, not the index an
		// installer resolves. ghcr.io lists it first and refuses to serve it
		// to a request for an index.
		if strings.Contains(t, "--") {
			continue
		}
		dg, err := publishedLayer(repo.Tag(t), osn, arch, opts)
		if err != nil {
			return fmt.Errorf("%s:%s: %w", repo, t, err)
		}
		if dg == p.Digest {
			return nil
		}
		served = append(served, fmt.Sprintf("%s=%q", t, dg))
	}
	return fmt.Errorf("%s serves no %s %s with layer %s (served: %v)", repo, p.Version, platform, p.Digest, served)
}

// publishedLayer is the digest of the first layer, the one an installer
// extracts, of the artifact tag holds for os/arch; empty when it holds none.
func publishedLayer(tag name.Tag, osn, arch string, opts []remote.Option) (string, error) {
	idx, err := remote.Index(tag, opts...)
	if err != nil {
		return "", err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return "", err
	}
	// The first match, as the installer picks it.
	var pick *v1.Descriptor
	for i, m := range im.Manifests {
		if pick == nil && m.Platform != nil && m.Platform.OS == osn && m.Platform.Architecture == arch {
			pick = &im.Manifests[i]
		}
	}
	if pick == nil {
		return "", nil
	}
	img, err := idx.Image(pick.Digest)
	if err != nil {
		return "", err
	}
	m, err := img.Manifest()
	if err != nil {
		return "", err
	}
	if len(m.Layers) == 0 {
		return "", nil
	}
	return m.Layers[0].Digest.String(), nil
}
