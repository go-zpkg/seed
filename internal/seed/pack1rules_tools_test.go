package seed

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// ownerIn is the project that gets rel, "" for none and "drop" for a dropped path.
func ownerIn(rules []Pack1Rule, rel string) string {
	if dropped(rules, rel) {
		return "drop"
	}
	for _, r := range rules {
		if !r.Drop && r.claims(rel) {
			return r.Project
		}
	}
	return ""
}

func TestToolsRulesFollowThePins(t *testing.T) {
	f, err := os.Open("../../seed1/tools-sources.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	pins, err := ParsePins(f)
	if err != nil {
		t.Fatal(err)
	}
	projects := map[string]string{
		"autoconf":   "gnu.org/autoconf",
		"automake":   "gnu.org/automake",
		"libtool":    "gnu.org/libtool",
		"help2man":   "gnu.org/help2man",
		"texinfo":    "gnu.org/texinfo",
		"pkg-config": "freedesktop.org/pkg-config",
		"perl":       "perl.org",
	}
	versions := map[string]string{}
	for _, r := range ToolsRules {
		versions[r.Project] = r.Version
	}
	for _, s := range pins.Srcs {
		stem, _, ok := strings.Cut(s.Name, ".tar.")
		i := strings.LastIndex(stem, "-")
		if !ok || i < 0 {
			t.Fatalf("pin %q is not name-version.tar.*", s.Name)
		}
		p, known := projects[stem[:i]]
		if !known {
			t.Errorf("pin %q: no project of the table is built from it", s.Name)
			continue
		}
		delete(projects, stem[:i])
		if versions[p] != stem[i+1:] {
			t.Errorf("%s: ToolsRules has %q, tools-sources.txt pins %q", p, versions[p], stem[i+1:])
		}
	}
	for name := range projects {
		t.Errorf("no pin for %s", name)
	}
}

// Everything but the replaced and added projects is cut as in seed1: another
// rule would give an unchanged package another digest.
func TestToolsRulesKeepTheRestOfSeed1(t *testing.T) {
	added := map[string]bool{}
	for _, r := range toolsAdded {
		added[r.Project] = true
	}
	var kept []Pack1Rule
	for _, r := range ToolsRules {
		if !added[r.Project] {
			kept = append(kept, r)
		}
	}
	if len(kept) != len(Seed1Rules) || len(ToolsRules) != len(Seed1Rules)+5 {
		t.Fatalf("%d rules, %d of them from the %d of seed1", len(ToolsRules), len(kept), len(Seed1Rules))
	}
	for i, r := range kept {
		want := Seed1Rules[i]
		switch r.Project {
		case "gnu.org/texinfo", "perl.org":
			if r.Version == want.Version {
				t.Errorf("%s: still at %s", r.Project, r.Version)
			}
			want.Version = r.Version
		case "gnu.org/bison":
			if reflect.DeepEqual(r.Prefixes, want.Prefixes) {
				t.Error("bison still owns all of share/aclocal")
			}
			want.Prefixes = r.Prefixes
		}
		if !reflect.DeepEqual(r, want) {
			t.Errorf("rule %d (%s) differs from seed1's", i, r.Project)
		}
	}
	// The derivation must not write through to the table it starts from.
	if got := ownerIn(Seed1Rules, "share/aclocal/anything.m4"); got != "gnu.org/bison" {
		t.Errorf("seed1: share/aclocal belongs to %q", got)
	}
}

func TestToolsRulesOwners(t *testing.T) {
	for rel, want := range map[string]string{
		"share/aclocal/bison-i18n.m4":              "gnu.org/bison",
		"share/aclocal/README":                     "gnu.org/automake",
		"share/aclocal/pkg.m4":                     "freedesktop.org/pkg-config",
		"share/aclocal/libtool.m4":                 "gnu.org/libtool",
		"share/aclocal/lt~obsolete.m4":             "gnu.org/libtool",
		"share/aclocal/unknown.m4":                 "",
		"share/aclocal-1.20/init.m4":               "gnu.org/automake",
		"share/autoconf/autoconf/c.m4":             "gnu.org/autoconf",
		"share/libtool/build-aux/ltmain.sh":        "gnu.org/libtool",
		"lib/libltdl.so.7.3.6":                     "gnu.org/libtool",
		"bin/libtool-next-version":                 "gnu.org/libtool",
		"lib/libltdl.a":                            "gnu.org/libtool",
		"lib/libltdl.la":                           "drop",
		"lib/libdl.so.2":                           "gnu.org/glibc",
		"include/ltdl.h":                           "gnu.org/libtool",
		"include/libltdl/lt_error.h":               "gnu.org/libtool",
		"bin/perl5.44.0":                           "perl.org",
		"lib/texi2any/XS_extension/XSParagraph.la": "gnu.org/texinfo",
	} {
		if got := ownerIn(ToolsRules, rel); got != want {
			t.Errorf("%s: owned by %q, want %q", rel, got, want)
		}
	}
}

func TestRulesNamed(t *testing.T) {
	for name, want := range map[string]string{"seed1": "5.42.0", "tools": "5.44.0"} {
		rules, err := RulesNamed(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rules {
			if r.Project == "perl.org" && r.Version != want {
				t.Errorf("%s: perl %s, want %s", name, r.Version, want)
			}
		}
	}
	for _, bad := range []string{"", "seed2", "Tools"} {
		if rules, err := RulesNamed(bad); err == nil || rules != nil {
			t.Errorf("%q: %d rules, err %v", bad, len(rules), err)
		}
	}
}
