package seed

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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
		if len(line) < 43 {
			return nil, fmt.Errorf("line %d: too short for a submodule status", n)
		}
		if line[0] != ' ' {
			return nil, fmt.Errorf("line %d: submodule flag %q: not at its recorded commit", n, line[0])
		}
		commit := line[1:41]
		if !isHex40(commit) || line[41] != ' ' {
			return nil, fmt.Errorf("line %d: no 40-hex commit", n)
		}
		p := line[42:]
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
	err := filepath.WalkDir(base, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == ".git" {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s: seed file is not a regular file", p)
		}
		sum, err := hashFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(base, p)
		out = append(out, FileSum{Name: filepath.ToSlash(rel), SHA256: sum, Size: fi.Size()})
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
	Pass        string
	Cores       string
	RunURL      string
	WorkflowRef string
	RunnerImage string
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
	for _, s := range in.Seeds {
		deps = append(deps, map[string]any{"name": "seed:" + s.Name, "digest": map[string]string{"sha256": s.SHA256}})
	}
	return map[string]any{
		"buildDefinition": map[string]any{
			"buildType": BuildType,
			"externalParameters": map[string]any{
				"liveBootstrapCommit": in.LBCommit,
				"pass":                in.Pass,
				"cores":               in.Cores,
				"command":             "rootfs.py --bwrap --external-sources --cores N --internal-ci <pass> --mirror file://<mirror>",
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
