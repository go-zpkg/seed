package seed

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// revisedTag matches the start of a tag of an image that seed1/*.sh revises: the
// native x86_64 roots and every aarch64 image, in the three spellings the
// workflows use for the commit. The -cross and -stage2 x86_64 images and the
// seed0 passes have no revision.
var revisedTag = regexp.MustCompile(`/seed0:lb-(?:\$\{\{ (?:env\.LB_COMMIT|inputs\.lb-commit) \}\}|\$\{LB_COMMIT\})-(?:seed[123](?:-aarch64)?|(?:cross|stage2)-aarch64)(\S*(?: \S+ \}\}\S*)?)`)

// Every workflow that names a revised image names the same revision, and no
// reference leaves it out: a missed one would pull, or refuse to replace, the
// tag of the previous revision.
func TestWorkflowTagsCarryTheRevision(t *testing.T) {
	revLine := regexp.MustCompile(`(?m)^  SEED1_REV: (r[0-9]+)$`)
	ends := map[string]string{
		"workflows/seed1.yml":                     "-${{ env.SEED1_REV }}",
		"workflows/seed2.yml":                     "-${{ env.SEED1_REV }}",
		"workflows/aarch64.yml":                   "-${{ env.SEED1_REV }}",
		"workflows/seed1-tools.yml":               "-${{ env.SEED1_REV }}",
		"workflows/seed1-packages.yml":            `-${SEED1_REV}"`,
		"actions/native-aarch64-build/action.yml": "-${{ inputs.seed1-rev }}",
	}
	github := filepath.Join("..", "..", ".github")
	files, err := filepath.Glob(filepath.Join(github, "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	actions, err := filepath.Glob(filepath.Join(github, "actions", "*", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	rev, seen := "", map[string]bool{}
	for _, f := range append(files, actions...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(github, f)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		revs := revLine.FindAllSubmatch(b, -1)
		if strings.HasPrefix(rel, "workflows/") && ends[rel] != "" && len(revs) != 1 {
			t.Errorf("%s: SEED1_REV is defined %d times, want once", rel, len(revs))
		}
		// The revision is an input of the native build action alone: a call
		// without it would end the tag in "-", and another action would ignore it.
		for _, step := range strings.Split(string(b), "\n      - ")[1:] {
			native := strings.HasPrefix(step, "uses: ./.github/actions/native-aarch64-build\n")
			// The split took the newline that ends the step.
			passes := strings.Contains(step+"\n", "\n          seed1-rev: ${{ env.SEED1_REV }}\n")
			if native && !passes {
				t.Errorf("%s: a native-aarch64-build step does not pass seed1-rev:\n%.120s", rel, step)
			}
			if !native && strings.Contains(step, " seed1-rev:") {
				t.Errorf("%s: a step other than native-aarch64-build passes seed1-rev:\n%.120s", rel, step)
			}
		}
		for _, m := range revs {
			if rev == "" {
				rev = string(m[1])
			}
			if string(m[1]) != rev {
				t.Errorf("%s: SEED1_REV is %s, another workflow says %s", rel, m[1], rev)
			}
		}
		for _, m := range revisedTag.FindAllSubmatch(b, -1) {
			seen[rel] = true
			if want := ends[rel]; want == "" || string(m[1]) != want {
				t.Errorf("%s: %s: the tag must end with %q", rel, m[0], want)
			}
		}
	}
	if rev == "" {
		t.Error("no workflow defines SEED1_REV")
	}
	for f := range ends {
		if !seen[f] {
			t.Errorf("%s: no revised tag found", f)
		}
	}
}

// The tools image has its own revision: the workflow that builds it and the one
// that repackages it name the same, and every tag carries it.
func TestWorkflowToolsTagsCarryTheRevision(t *testing.T) {
	revLine := regexp.MustCompile(`(?m)^  TOOLS_REV: (r[0-9]+)$`)
	tag := regexp.MustCompile(`/seed0:lb-(?:\$\{\{ env\.LB_COMMIT \}\}|\$\{LB_COMMIT\})-tools(\S*(?: \S+ \}\}\S*)?)`)
	ends := map[string]string{
		"seed1-tools.yml":    "-${{ env.TOOLS_REV }}",
		"seed1-packages.yml": `-${TOOLS_REV}"`,
	}
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	rev, seen := "", map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(f)
		revs := revLine.FindAllSubmatch(b, -1)
		if ends[name] != "" && len(revs) != 1 {
			t.Errorf("%s: TOOLS_REV is defined %d times, want once", name, len(revs))
		}
		for _, m := range revs {
			if rev == "" {
				rev = string(m[1])
			}
			if string(m[1]) != rev {
				t.Errorf("%s: TOOLS_REV is %s, another workflow says %s", name, m[1], rev)
			}
		}
		for _, m := range tag.FindAllSubmatch(b, -1) {
			seen[name] = true
			if want := ends[name]; want == "" || string(m[1]) != want {
				t.Errorf("%s: %s: the tag must end with %q", name, m[0], want)
			}
		}
	}
	for f := range ends {
		if !seen[f] {
			t.Errorf("%s: no tools tag found", f)
		}
	}
}
