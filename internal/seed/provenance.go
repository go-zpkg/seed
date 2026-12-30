package seed

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Submodule is one line of `git submodule status --recursive`.
type Submodule struct {
	Commit string
	Path   string
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	return isHexString(s)
}

func isHexString(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ParseSubmoduleStatus reads `git submodule status --recursive`. Only a
// submodule checked out at exactly its recorded commit (a leading space) is
// accepted: '-' (not initialised), '+' (another commit) and 'U' (conflicts)
// all mean the build input is not the pinned one.
func ParseSubmoduleStatus(r io.Reader) ([]Submodule, error) {
	var out []Submodule
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		// line is not blank, so line[0] exists.
		if line[0] != ' ' {
			return nil, fmt.Errorf("line %d: submodule flag %q: not at its recorded commit", n, line[0])
		}
		commit, p, ok := strings.Cut(line[1:], " ")
		if !ok || !isHex40(commit) {
			return nil, fmt.Errorf("line %d: no 40-hex commit", n)
		}
		if i := strings.LastIndex(p, " ("); i >= 0 && strings.HasSuffix(p, ")") {
			p = p[:i]
		}
		if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			return nil, fmt.Errorf("line %d: submodule path %q refused", n, p)
		}
		out = append(out, Submodule{Commit: commit, Path: p})
	}
	return out, sc.Err()
}

// HeadCommit reads the detached HEAD of a git checkout from its .git/HEAD.
// A branch name or a short value is refused: the pin is a full commit.
func HeadCommit(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD"))
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if !isHex40(s) {
		return "", fmt.Errorf("%s/.git/HEAD is %q, not a detached 40-hex commit", dir, s)
	}
	return s, nil
}

// SeedFiles hashes every file under the bootstrap-seeds submodule (the binary
// seed: hex0 and the kaem/builder bootstrap files), skipping git metadata.
func SeedFiles(lbDir string, subs []Submodule) ([]FileSum, error) {
	var root string
	for _, s := range subs {
		if filepath.Base(s.Path) == "bootstrap-seeds" {
			root = s.Path
		}
	}
	if root == "" {
		return nil, errors.New("no bootstrap-seeds submodule in the status")
	}
	base := filepath.Join(lbDir, root)
	var out []FileSum
	err := filepath.Walk(base, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			if fi.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if fi.Name() == ".git" { // a submodule's gitlink file
			return nil
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s: seed file is not a regular file", p)
		}
		sum, size, err := hashFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p) // p lies under base
		out = append(out, FileSum{Name: filepath.ToSlash(rel), SHA256: sum, Size: size})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("bootstrap-seeds holds no files")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Inputs is everything the provenance records about one build.
type Inputs struct {
	LBCommit    string
	Submodules  []Submodule
	Seeds       []FileSum
	Mirror      *Mirror
	MirrorRef   string // OCI reference of the published mirror, by digest, if any
	BaseRef     string // <repo>@sha256:<hex> of the previous pass's image; required after pass1
	Pass        string
	Cores       string
	RunURL      string
	WorkflowRef string
	RunnerImage string
	// Command is what the build ran. Empty means the live-bootstrap rootfs.py
	// command of pass1..pass3; any other pass must say its own.
	Command string
	// Sources1Ref is the seed1-sources (or seed1-tools-sources) image
	// (<repo>@sha256:<hex>) a build read, recorded under its repository's name;
	// WorkflowCommit is the go-zpkg/seed commit whose scripts ran. Both are required
	// for a pass other than pass1..pass3.
	Sources1Ref    string
	WorkflowCommit string
}

const rootfsCommand = "rootfs.py --bwrap --external-sources --cores N --internal-ci <pass> --mirror file://<mirror>"

// refDigest returns the hex digest of <repo>@sha256:<64 hex>, or an error.
func refDigest(ref string) (string, error) {
	i := strings.LastIndex(ref, "@sha256:")
	hexd := ""
	if i > 0 { // a repository must precede the digest
		hexd = ref[i+len("@sha256:"):]
	}
	if len(hexd) != 64 || !isHexString(hexd) {
		return "", fmt.Errorf("image %q is not <repo>@sha256:<64 hex>", ref)
	}
	return hexd, nil
}

// sourcesName names a sources image in the dependencies by the last element of
// its repository: seed1-sources, or seed1-tools-sources for the tools.
func sourcesName(ref string) string {
	repo, _, _ := strings.Cut(ref, "@")
	return path.Base(repo)
}

const (
	// LBRepo is where live-bootstrap lives.
	LBRepo = "git+https://github.com/fosslinux/live-bootstrap"
	// BuildType names the build recipe the predicate describes.
	BuildType = "https://github.com/go-zpkg/seed/buildtypes/live-bootstrap/v1"
)

// Predicate builds the SLSA provenance v1 predicate (https://slsa.dev/spec/v1.0/provenance)
// for one build. It refuses an input that would leave a promised field empty.
func Predicate(in Inputs) (map[string]any, error) {
	switch {
	case !isHex40(in.LBCommit):
		return nil, errors.New("live-bootstrap commit is not 40 hex digits")
	case in.Mirror == nil || in.Mirror.Digest == "":
		return nil, errors.New("no mirror digest")
	case len(in.Seeds) == 0:
		return nil, errors.New("no seed digests")
	case in.RunURL == "" || in.RunnerImage == "" || in.WorkflowRef == "":
		return nil, errors.New("run URL, workflow ref and runner image are all required")
	case in.Pass == "":
		return nil, errors.New("no pass")
	}
	deps := []map[string]any{
		{"uri": LBRepo, "digest": map[string]string{"gitCommit": in.LBCommit}},
	}
	for _, s := range in.Submodules {
		deps = append(deps, map[string]any{
			"name":   "submodule:" + s.Path,
			"digest": map[string]string{"gitCommit": s.Commit},
		})
	}
	mir := map[string]any{
		"name":   "distfile-mirror",
		"digest": map[string]string{"sha256": in.Mirror.Digest},
		"annotations": map[string]any{
			"listing": "sha256 of the sorted '<sha256>  <name>' lines of the mirror directory",
			"files":   len(in.Mirror.Files),
		},
	}
	if in.MirrorRef != "" {
		mir["uri"] = in.MirrorRef
	}
	deps = append(deps, mir)
	if in.BaseRef != "" {
		if in.Pass == "pass1" {
			return nil, errors.New("pass1 starts from the bootstrap seed, not from a published image: a base image reference is refused")
		}
		i := strings.LastIndex(in.BaseRef, "@sha256:")
		hexd := ""
		if i > 0 { // a repository must precede the digest
			hexd = in.BaseRef[i+len("@sha256:"):]
		}
		if len(hexd) != 64 || !isHexString(hexd) {
			return nil, fmt.Errorf("base image %q is not <repo>@sha256:<64 hex>", in.BaseRef)
		}
		deps = append(deps, map[string]any{
			"name":   "base-image",
			"uri":    in.BaseRef,
			"digest": map[string]string{"sha256": hexd},
			"annotations": map[string]any{
				"role": "the previous pass's published image, whose rootfs this pass started from",
			},
		})
	} else if in.Pass != "pass1" {
		return nil, fmt.Errorf("%s starts from the previous pass's image: a base image reference is required", in.Pass)
	}
	for _, s := range in.Seeds {
		deps = append(deps, map[string]any{"name": "seed:" + s.Name, "digest": map[string]string{"sha256": s.SHA256}})
	}
	command := in.Command
	switch in.Pass {
	case "pass1", "pass2", "pass3":
		if command == "" {
			command = rootfsCommand
		}
	default:
		if command == "" {
			return nil, fmt.Errorf("%s is not a live-bootstrap pass: the command it ran is required", in.Pass)
		}
		if !isHex40(in.WorkflowCommit) {
			return nil, fmt.Errorf("%s: the workflow commit (40 hex) is required", in.Pass)
		}
		if in.Sources1Ref == "" {
			return nil, fmt.Errorf("%s: the seed1-sources image it read is required", in.Pass)
		}
	}
	if in.Sources1Ref != "" {
		hexd, err := refDigest(in.Sources1Ref)
		if err != nil {
			return nil, fmt.Errorf("seed1-sources %w", err)
		}
		deps = append(deps, map[string]any{
			"name":   sourcesName(in.Sources1Ref),
			"uri":    in.Sources1Ref,
			"digest": map[string]string{"sha256": hexd},
		})
	}
	if in.WorkflowCommit != "" {
		if !isHex40(in.WorkflowCommit) {
			return nil, errors.New("workflow commit is not 40 hex digits")
		}
		deps = append(deps, map[string]any{
			"name":   "workflow-scripts",
			"uri":    "git+https://github.com/go-zpkg/seed",
			"digest": map[string]string{"gitCommit": in.WorkflowCommit},
		})
	}
	return map[string]any{
		"buildDefinition": map[string]any{
			"buildType": BuildType,
			"externalParameters": map[string]any{
				"liveBootstrapCommit": in.LBCommit,
				"pass":                in.Pass,
				"cores":               in.Cores,
				"command":             command,
			},
			"internalParameters":   map[string]any{"runnerImage": in.RunnerImage},
			"resolvedDependencies": deps,
		},
		"runDetails": map[string]any{
			"builder":  map[string]any{"id": in.WorkflowRef},
			"metadata": map[string]any{"invocationId": in.RunURL},
		},
	}, nil
}

// WriteJSON writes v as indented JSON with a trailing newline.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
