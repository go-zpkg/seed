package seed

import (
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/go-attest/sign"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// ErrNotFixedPoint is returned by CheckFixedPoint when no signed statement
// shows that the image reproduced itself.
var ErrNotFixedPoint = errors.New("not the fixed point")

// builderPrefix starts the builder.id of every run this repository publishes
// from: the workflows write ${{ github.workflow_ref }} there.
const builderPrefix = "go-zpkg/seed/.github/workflows/"

// workflowName is a plain <name>.yml: ASCII letters, digits, '_', '-' and
// single dots between them.
var workflowName = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\.yml$`)

// externalParameters are the keys of buildDefinition.externalParameters that
// this repository's publisher writes. SLSA asks a verifier to reject any other.
var externalParameters = []string{"command", "cores", "liveBootstrapCommit", "pass"}

// CheckFixedPoint requires evidence, signed under pin, that the image digest of
// ref's repository is a fixed point: an attestation whose subject is digest and
// whose base image is digest too, that is, a build that started from this image
// and produced it bit for bit. A signed image that merely carries a pass's tag
// has no such statement.
//
// The statement must also name wantPass as the pass that made it, hold exactly
// one base-image, and name the live-bootstrap commit that ref's tag
// (lb-<commit>-...) names. It returns the pass.
func CheckFixedPoint(ref, pin, digest, wantPass string, opts []remote.Option) (string, error) {
	tag, pub, err := parseTrusted(ref, pin)
	if err != nil {
		return "", err
	}
	dg, err := v1.NewHash(digest)
	if err != nil {
		return "", fmt.Errorf("digest %q: %w", digest, err)
	}
	if dg.Algorithm != "sha256" {
		return "", fmt.Errorf("digest %q: only sha256 is supported", digest)
	}
	if wantPass == "" {
		return "", errors.New("no pass name to require")
	}
	lbc, ok := strings.CutPrefix(tag.TagStr(), "lb-")
	lbc, _, _ = strings.Cut(lbc, "-")
	if !ok || !isHex40(lbc) {
		return "", fmt.Errorf("tag %q does not name a live-bootstrap commit (lb-<40 hex>-...)", tag.TagStr())
	}
	repo := tag.Context()
	att := repo.Tag("sha256-" + dg.Hex + ".att")
	layers, err := readAttestations(att, opts)
	if err != nil {
		return "", err
	}
	var why []error
	for i, l := range layers {
		pass, err := selfBuilt(l, pub, repo.Name(), dg.Hex, wantPass, lbc)
		if err == nil {
			return pass, nil
		}
		why = append(why, fmt.Errorf("statement %d: %w", i, err))
	}
	if len(layers) == 0 {
		why = append(why, errors.New("no attestation"))
	}
	return "", fmt.Errorf("%s@%s: %w: no signed statement of a build from this image that produced it: %w",
		repo.Name(), dg, ErrNotFixedPoint, errors.Join(why...))
}

// selfBuilt verifies one DSSE layer under pub and requires its statement to be
// SLSA provenance of repo@hexd built from the base image hexd, by the pass
// wantPass of the live-bootstrap commit lbc.
func selfBuilt(l mutate.Addendum, pub []byte, repo, hexd, wantPass, lbc string) (string, error) {
	// readAttestations made a static layer from bytes it already bounded.
	mt := impossible(l.Layer.MediaType())
	if string(mt) != DSSEMediaType {
		return "", fmt.Errorf("media type %q is not a DSSE envelope", mt)
	}
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	rc := impossible(l.Layer.Compressed())
	defer rc.Close()
	if err := json.NewDecoder(rc).Decode(&env); err != nil {
		return "", fmt.Errorf("envelope: %w", err)
	}
	if env.PayloadType != InTotoPayloadType {
		return "", fmt.Errorf("payload type %q", env.PayloadType)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", fmt.Errorf("payload: %w", err)
	}
	signed := false
	for _, s := range env.Signatures {
		if sign.VerifyBlob(PAE(env.PayloadType, body), s.Sig, pub) == nil {
			signed = true
			break
		}
	}
	if !signed {
		return "", errors.New("no signature verifies under the trusted key")
	}
	// Nothing below is read before the signature held.
	var st struct {
		Type    string `json:"_type"`
		Subject []struct {
			Name   string            `json:"name"`
			Digest map[string]string `json:"digest"`
		} `json:"subject"`
		PredicateType string `json:"predicateType"`
		Predicate     struct {
			BuildDefinition struct {
				BuildType          string `json:"buildType"`
				ExternalParameters struct {
					Pass                string `json:"pass"`
					LiveBootstrapCommit string `json:"liveBootstrapCommit"`
				} `json:"externalParameters"`
				ResolvedDependencies []struct {
					Name   string            `json:"name"`
					Digest map[string]string `json:"digest"`
				} `json:"resolvedDependencies"`
			} `json:"buildDefinition"`
			RunDetails struct {
				Builder struct {
					ID string `json:"id"`
				} `json:"builder"`
			} `json:"runDetails"`
		} `json:"predicate"`
	}
	// encoding/json keeps the last of two equal keys and matches a key to a
	// field whatever its case, so another reader of the same signed bytes may
	// see another statement. The v2 decoder refuses duplicates and matches
	// case exactly: both must read the same thing.
	strict := st
	if err := jsonv2.Unmarshal(body, &strict); err != nil {
		return "", fmt.Errorf("statement: %w", err)
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return "", fmt.Errorf("statement: %w", err)
	}
	if !reflect.DeepEqual(st, strict) {
		return "", errors.New("statement: a case-variant key changes what it says")
	}
	if st.PredicateType != SLSAPredicateType {
		return "", fmt.Errorf("predicate type %q", st.PredicateType)
	}
	if st.Type != InTotoStatementType {
		return "", fmt.Errorf("statement type %q, not %q", st.Type, InTotoStatementType)
	}
	if len(st.Subject) != 1 || st.Subject[0].Name != repo || st.Subject[0].Digest["sha256"] != hexd {
		return "", fmt.Errorf("subject is not %s@sha256:%s", repo, hexd)
	}
	bd := st.Predicate.BuildDefinition
	if bd.BuildType != BuildType {
		return "", fmt.Errorf("build type %q, not %q", bd.BuildType, BuildType)
	}
	// Any workflow of this repository, as it stands on main.
	id := st.Predicate.RunDetails.Builder.ID
	file, gitRef, _ := strings.Cut(id, "@")
	name, ours := strings.CutPrefix(file, builderPrefix)
	if !ours || strings.Contains(name, "/") || gitRef != "refs/heads/main" {
		return "", fmt.Errorf("builder %q is not a workflow of %s on main", id, builderPrefix)
	}
	if !workflowName.MatchString(name) {
		return "", fmt.Errorf("builder workflow %q is not a plain <name>.yml", name)
	}
	// Read with exact-case names, as a case-sensitive verifier reads them.
	var all struct {
		Predicate struct {
			BuildDefinition struct {
				ExternalParameters map[string]any `json:"externalParameters"`
			} `json:"buildDefinition"`
		} `json:"predicate"`
	}
	err = jsonv2.Unmarshal(body, &all)
	var unknown []string
	for k := range all.Predicate.BuildDefinition.ExternalParameters {
		if !slices.Contains(externalParameters, k) {
			unknown = append(unknown, k)
		}
	}
	if err != nil || len(unknown) > 0 {
		slices.Sort(unknown)
		return "", fmt.Errorf("unknown externalParameters %q (%v)", unknown, err)
	}
	if p := bd.ExternalParameters.Pass; p != wantPass {
		return "", fmt.Errorf("made by pass %q, not %q", p, wantPass)
	}
	if c := bd.ExternalParameters.LiveBootstrapCommit; c != lbc {
		return "", fmt.Errorf("live-bootstrap commit %q, not the tag's %q", c, lbc)
	}
	bases := 0
	for _, d := range bd.ResolvedDependencies {
		if d.Name == "base-image" {
			bases++
		}
	}
	if bases != 1 {
		return "", fmt.Errorf("%d base-image entries, want exactly one", bases)
	}
	for _, d := range bd.ResolvedDependencies {
		if d.Name == "base-image" && d.Digest["sha256"] == hexd {
			return bd.ExternalParameters.Pass, nil
		}
	}
	return "", fmt.Errorf("pass %q was not built from this image", bd.ExternalParameters.Pass)
}
