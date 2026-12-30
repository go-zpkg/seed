package seed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tent struct {
	name, body, link string
	typ              byte
}

func layer(t *testing.T, es []tent) *bytes.Reader {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o755, Linkname: e.link}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b.Bytes())
}

// inPack is the path of a tarball entry below the <project>/v<version>/ the
// installer looks for; an entry outside it fails the test. The tarball itself is
// <out>/<project>/v<version>.tar.gz, which is where the expected one is read.
func inPack(t *testing.T, tarball, entry string) string {
	t.Helper()
	stem := filepath.ToSlash(strings.TrimSuffix(tarball, ".tar.gz"))
	v := stem[strings.LastIndex(stem, "/"):]
	project, rel, ok := strings.Cut(entry, v+"/")
	if !ok || project == "" || !strings.HasSuffix(stem, "/"+project+v) {
		t.Errorf("%s: entry %q is not under <project>%s/", tarball, entry, v)
	}
	return rel
}

func readPack(t *testing.T, p string) map[string]string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[inPack(t, p, h.Name)] = string(b)
	}
}

var testRules = []Pack1Rule{
	{Drop: true, Prefixes: []string{"share/man", "etc/rpc"}},
	{Project: "gnu.org/gcc", Version: "1", Prefixes: []string{"bin/gcc"}},
	{Project: "gnu.org/glibc", Version: "2", Prefixes: []string{"include"}, Globs: []string{"lib/libc.so*"}},
}

func TestPack1Splits(t *testing.T) {
	out := t.TempDir()
	in := layer(t, []tent{
		{name: "bin", typ: tar.TypeSymlink, link: "usr/bin"},
		{name: "usr/", typ: tar.TypeDir},
		{name: "usr/bin/gcc", body: "elf"},
		{name: "usr/include/stdio.h", body: "h"},
		{name: "usr/lib/libc.so", body: "/* GNU ld script */\nGROUP ( /usr/lib/libc.so.6 /usr/lib/libc_nonshared.a )"},
		{name: "usr/share/man/man1/gcc.1", body: "man"},
		{name: "etc/rpc", body: "x"},
	})
	rep, err := Pack1(in, testRules, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Dropped != 4 {
		t.Errorf("Dropped = %d, want 4 (layout symlink, usr/ directory, man page, etc/rpc)", rep.Dropped)
	}
	gcc := readPack(t, filepath.Join(out, "gnu.org/gcc/v1.tar.gz"))
	if len(gcc) != 1 || gcc["bin/gcc"] != "elf" {
		t.Errorf("gcc = %v", gcc)
	}
	glibc := readPack(t, filepath.Join(out, "gnu.org/glibc/v2.tar.gz"))
	if glibc["include/stdio.h"] != "h" {
		t.Errorf("glibc = %v", glibc)
	}
	if ls := glibc["lib/libc.so"]; !strings.Contains(ls, "( libc.so.6 libc_nonshared.a") || strings.Contains(ls, "/usr/") {
		t.Errorf("linker script not relocated: %q", ls)
	}
	if len(rep.Relocate) != 1 || rep.Relocate[0] != "gnu.org/glibc:lib/libc.so" {
		t.Errorf("Relocate = %v", rep.Relocate)
	}
}

func TestPack1RefusesUnclaimed(t *testing.T) {
	for _, name := range []string{"usr/bin/mystery", "opt/thing", "etc/passwd"} {
		rep, err := Pack1(layer(t, []tent{{name: name, body: "x"}}), testRules, t.TempDir())
		if !errors.Is(err, ErrUnclaimed) {
			t.Fatalf("%s: err = %v, want ErrUnclaimed", name, err)
		}
		if rep == nil || len(rep.Unclaimed) != 1 || rep.Unclaimed[0] != name {
			t.Errorf("%s: Unclaimed = %+v", name, rep)
		}
	}
}

func TestPack1RefusesSpecialEntries(t *testing.T) {
	_, err := Pack1(layer(t, []tent{{name: "usr/bin/gcc", typ: tar.TypeLink, link: "usr/bin/cc"}}), testRules, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "not a file or a symlink") {
		t.Fatalf("err = %v", err)
	}
}

// A Drop rule wins over an owner's broader prefix.
func TestPack1DropBeforeOwner(t *testing.T) {
	rules := []Pack1Rule{
		{Project: "p", Version: "1", Prefixes: []string{"share"}},
		{Drop: true, Prefixes: []string{"share/man"}},
	}
	out := t.TempDir()
	rep, err := Pack1(layer(t, []tent{{name: "usr/share/man/a.1", body: "m"}, {name: "usr/share/k", body: "k"}}), rules, out)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Dropped != 1 {
		t.Errorf("Dropped = %d", rep.Dropped)
	}
	if got := readPack(t, filepath.Join(out, "p/v1.tar.gz")); len(got) != 1 || got["share/k"] != "k" {
		t.Errorf("pack = %v", got)
	}
}

func TestRelocateLinkerScript(t *testing.T) {
	in := "/* GNU ld script */\nGROUP ( /usr/lib/libc.so.6 /usr/lib/libc_nonshared.a  AS_NEEDED ( /usr/lib/ld-linux-x86-64.so.2 ) )\n"
	out, changed := RelocateLinkerScript([]byte(in))
	if !changed || strings.Contains(string(out), "/usr/") {
		t.Errorf("changed=%v out=%q", changed, out)
	}
	for _, binary := range []string{"\x7fELF\x00\x01", "plain text without paths"} {
		if _, changed := RelocateLinkerScript([]byte(binary)); changed {
			t.Errorf("%q was rewritten", binary)
		}
	}
}

// Files only the native gcc pass of seed1/native.sh installs.
func TestSeed1RulesClaimLibcc1(t *testing.T) {
	for _, rel := range []string{"lib/libcc1.so", "lib/libcc1.so.0.0.0", "lib/gcc/x86_64-seed-linux-gnu/15.2.0/plugin/libcp1plugin.la", "lib/gcc/x86_64-seed-linux-gnu/15.2.0/plugin/libcp1plugin.so"} {
		owner := ""
		for _, r := range Seed1Rules {
			if r.claims(rel) {
				owner = r.Project
				break
			}
		}
		if owner != "gnu.org/gcc" {
			t.Errorf("%s: owned by %q, want gnu.org/gcc", rel, owner)
		}
	}
}

// A header no rule lists stops the split: it is not glibc's by default.
func TestSeed1RulesRefuseAnUnlistedHeader(t *testing.T) {
	in := layer(t, []tent{{name: "usr/include/stdio.h", body: "h"}, {name: "usr/include/mystery.h", body: "h"}})
	rep, err := Pack1(in, Seed1Rules, t.TempDir())
	if !errors.Is(err, ErrUnclaimed) || rep == nil || len(rep.Unclaimed) != 1 || rep.Unclaimed[0] != "usr/include/mystery.h" {
		t.Errorf("report %+v, err %v, want only mystery.h unclaimed", rep, err)
	}
}

// The versions of the pinned sources are written twice, in seed1/sources.txt
// and in Seed1Rules: a bumped pin must not leave the artifacts mislabelled.
func TestSeed1RulesFollowThePins(t *testing.T) {
	f, err := os.Open("../../seed1/sources.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pins, err := ParsePins(f)
	if err != nil {
		t.Fatal(err)
	}
	projects := map[string][]string{
		"glibc":     {"gnu.org/glibc"},
		"linux":     {"kernel.org/linux-headers"},
		"coreutils": {"gnu.org/coreutils"},
		"findutils": {"gnu.org/findutils"},
		"gcc":       {"gnu.org/gcc", "gnu.org/gcc/libstdcxx"},
		"binutils":  {"gnu.org/binutils"},
	}
	versions := map[string]string{}
	for _, r := range Seed1Rules {
		versions[r.Project] = r.Version
	}
	checked := 0
	for _, s := range pins.Srcs {
		name, rest, _ := strings.Cut(s.Name, "-")
		version, _, ok := strings.Cut(rest, ".tar.")
		if !ok {
			t.Fatalf("pin %q is not name-version.tar.*", s.Name)
		}
		for _, p := range projects[name] {
			checked++
			if versions[p] != version {
				t.Errorf("%s: Seed1Rules has %q, sources.txt pins %q", p, versions[p], version)
			}
		}
	}
	if checked != 7 {
		t.Errorf("%d projects checked against the pins, want 7", checked)
	}
}

// The first rule that has a path owns it, so a wide pattern silently takes a
// path that a later rule names in full (bin/sha*sum took perl's bin/shasum).
// Every path the table names literally must be owned by the rule that names it.
func TestSeed1RulesOwnWhatTheyName(t *testing.T) { ownWhatTheyName(t, Seed1Rules) }

func TestToolsRulesOwnWhatTheyName(t *testing.T) { ownWhatTheyName(t, ToolsRules) }

func ownWhatTheyName(t *testing.T, rules []Pack1Rule) {
	t.Helper()
	checked := 0
	for i, r := range rules {
		if r.Drop {
			continue
		}
		names := append([]string(nil), r.Prefixes...)
		for _, g := range r.Globs {
			if !strings.ContainsAny(g, `*?[\`) {
				names = append(names, g)
			}
		}
		for _, name := range names {
			checked++
			if dropped(rules, name) {
				t.Errorf("%s of %s is dropped", name, r.Project)
			}
			for _, earlier := range rules[:i] {
				if !earlier.Drop && earlier.claims(name) {
					t.Errorf("%s of %s goes to %s", name, r.Project, earlier.Project)
				}
			}
		}
	}
	if checked < 300 {
		t.Errorf("only %d literal paths checked", checked)
	}
}

// Every rule of the real table names a project and a version.
func TestSeed1RulesShape(t *testing.T) { rulesShape(t, Seed1Rules) }

func TestToolsRulesShape(t *testing.T) { rulesShape(t, ToolsRules) }

func rulesShape(t *testing.T, rules []Pack1Rule) {
	t.Helper()
	seen := map[string]bool{}
	for i, r := range rules {
		if r.Drop {
			if r.Project != "" || r.Version != "" {
				t.Errorf("rule %d: a Drop rule names a project", i)
			}
			continue
		}
		if r.Project == "" || r.Version == "" || len(r.Prefixes)+len(r.Globs) == 0 {
			t.Errorf("rule %d (%q) is incomplete", i, r.Project)
		}
		k := r.Project + "@" + r.Version
		if seen[k] {
			t.Errorf("%s appears in two rules", k)
		}
		seen[k] = true
	}
	for _, want := range []string{"gnu.org/glibc@2.41", "gnu.org/gcc@15.2.0", "gnu.org/binutils@2.41", "kernel.org/linux-headers@6.12.120"} {
		if !seen[want] {
			t.Errorf("table lacks %s", want)
		}
	}
}
