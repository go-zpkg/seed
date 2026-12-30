package seed

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const c40 = "0123456789abcdef0123456789abcdef01234567"

func TestParseSubmoduleStatus(t *testing.T) {
	good := " " + c40 + " bootstrap-seeds (heads/master)\n " + c40 + " sysa/x\n"
	subs, err := ParseSubmoduleStatus(strings.NewReader(good))
	if err != nil || len(subs) != 2 || subs[0].Path != "bootstrap-seeds" || subs[0].Commit != c40 {
		t.Fatalf("%+v %v", subs, err)
	}
	for _, bad := range []string{
		"-" + c40 + " a\n",
		"+" + c40 + " a\n",
		"U" + c40 + " a\n",
		" " + c40[:39] + "g a\n",
		" " + strings.ToUpper(c40) + " a\n",
		" " + c40 + " ../up\n",
		" " + c40 + " /abs\n",
		" short\n",
	} {
		if _, err := ParseSubmoduleStatus(strings.NewReader(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHeadCommit(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := filepath.Join(d, ".git", "HEAD")
	os.WriteFile(h, []byte(c40+"\n"), 0o644)
	if got, err := HeadCommit(d); err != nil || got != c40 {
		t.Fatalf("%q %v", got, err)
	}
	os.WriteFile(h, []byte("ref: refs/heads/master\n"), 0o644)
	if _, err := HeadCommit(d); err == nil {
		t.Error("a branch HEAD accepted as a pin")
	}
}

func TestSeedFiles(t *testing.T) {
	d := t.TempDir()
	root := filepath.Join(d, "bootstrap-seeds")
	os.MkdirAll(filepath.Join(root, "POSIX", "x86"), 0o755)
	os.MkdirAll(filepath.Join(root, ".git"), 0o755)
	os.WriteFile(filepath.Join(root, "POSIX", "x86", "hex0-seed"), []byte("seed"), 0o755)
	os.WriteFile(filepath.Join(root, ".git", "config"), []byte("x"), 0o644)
	subs := []Submodule{{Commit: c40, Path: "bootstrap-seeds"}}
	fs, err := SeedFiles(d, subs)
	if err != nil || len(fs) != 1 || fs[0].Name != "POSIX/x86/hex0-seed" || fs[0].SHA256 != hexOf([]byte("seed")) {
		t.Fatalf("%+v %v", fs, err)
	}
	if _, err := SeedFiles(d, nil); err == nil {
		t.Error("no bootstrap-seeds accepted")
	}
}

func goodInputs() Inputs {
	return Inputs{
		LBCommit:    c40,
		Submodules:  []Submodule{{Commit: c40, Path: "bootstrap-seeds"}},
		Seeds:       []FileSum{{Name: "a", SHA256: sum, Size: 1}},
		Mirror:      &Mirror{Digest: sum, Files: []FileSum{{Name: "a"}}},
		Pass:        "pass1",
		Cores:       "4",
		RunURL:      "https://github.com/go-zpkg/seed/actions/runs/1",
		WorkflowRef: "go-zpkg/seed/.github/workflows/seed.yml@refs/heads/main",
		RunnerImage: "ubuntu-24.04",
	}
}

func TestPredicate(t *testing.T) {
	p, err := Predicate(goodInputs())
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteJSON(&b, p); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{c40, sum, BuildType, "distfile-mirror", "seed:a"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("predicate lacks %q", want)
		}
	}
	mut := map[string]func(*Inputs){
		"commit":  func(i *Inputs) { i.LBCommit = "main" },
		"mirror":  func(i *Inputs) { i.Mirror = nil },
		"digest":  func(i *Inputs) { i.Mirror = &Mirror{} },
		"seeds":   func(i *Inputs) { i.Seeds = nil },
		"run":     func(i *Inputs) { i.RunURL = "" },
		"runner":  func(i *Inputs) { i.RunnerImage = "" },
		"builder": func(i *Inputs) { i.WorkflowRef = "" },
		"pass":    func(i *Inputs) { i.Pass = "" },
	}
	for n, f := range mut {
		in := goodInputs()
		f(&in)
		if _, err := Predicate(in); err == nil {
			t.Errorf("%s: incomplete inputs accepted", n)
		}
	}
}

func TestPredicateSeed1Stage(t *testing.T) {
	good := func() Inputs {
		in := goodInputs()
		in.Pass = "cross"
		in.BaseRef = "ghcr.io/go-zpkg/seed0@sha256:" + sum
		in.Command = "bwrap ... bash /in/cross.sh"
		in.Sources1Ref = "ghcr.io/go-zpkg/seed1-sources@sha256:" + sum
		in.WorkflowCommit = c40
		return in
	}
	p, err := Predicate(good())
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteJSON(&b, p); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"bash /in/cross.sh", "seed1-sources", "workflow-scripts"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("predicate lacks %q", want)
		}
	}
	if strings.Contains(b.String(), "rootfs.py") {
		t.Error("a seed1 stage claims the live-bootstrap command")
	}
	mut := map[string]func(*Inputs){
		"command":   func(i *Inputs) { i.Command = "" },
		"commit":    func(i *Inputs) { i.WorkflowCommit = "" },
		"badcommit": func(i *Inputs) { i.WorkflowCommit = "main" },
		"sources":   func(i *Inputs) { i.Sources1Ref = "" },
		"badref":    func(i *Inputs) { i.Sources1Ref = "ghcr.io/x/y:s1" },
	}
	for n, f := range mut {
		in := good()
		f(&in)
		if _, err := Predicate(in); err == nil {
			t.Errorf("%s: incomplete inputs accepted", n)
		}
	}
	// The tools build reads another image, and the predicate names that one.
	tools := good()
	tools.Pass = "tools"
	tools.Sources1Ref = "ghcr.io/go-zpkg/seed1-tools-sources@sha256:" + sum
	if p, err = Predicate(tools); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := WriteJSON(&b, p); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); !strings.Contains(s, `"name": "seed1-tools-sources"`) || strings.Contains(s, `"seed1-sources"`) {
		t.Errorf("the tools predicate does not name seed1-tools-sources alone:\n%s", s)
	}
	// A live-bootstrap pass may also record them, and keeps its default command.
	in := goodInputs()
	in.WorkflowCommit = c40
	p, err = Predicate(in)
	if err != nil {
		t.Fatal(err)
	}
	b.Reset()
	_ = WriteJSON(&b, p)
	if !strings.Contains(b.String(), "rootfs.py") || !strings.Contains(b.String(), "workflow-scripts") {
		t.Error("pass1 lost its command or the workflow commit")
	}
	in.WorkflowCommit = "zz"
	if _, err := Predicate(in); err == nil {
		t.Error("a malformed workflow commit was accepted on a live-bootstrap pass")
	}
}

func FuzzParseSubmoduleStatus(f *testing.F) {
	f.Add(" " + c40 + " bootstrap-seeds (heads/master)\n")
	f.Add("-" + c40 + " x\n")
	f.Add("\x00")
	f.Fuzz(func(t *testing.T, s string) {
		subs, err := ParseSubmoduleStatus(strings.NewReader(s))
		if err != nil {
			return
		}
		for _, m := range subs {
			if !isHex40(m.Commit) || m.Path == "" || strings.Contains(m.Path, "..") || strings.HasPrefix(m.Path, "/") {
				t.Fatalf("accepted %+v", m)
			}
		}
	})
}
