package seed

import "fmt"

// ToolsRules is the ownership table of the seed1 + tools rootfs, which
// seed1/tools.sh builds over seed1. It is Seed1Rules with the two projects that
// script replaces at their new version, and the five it adds.
//
// It is derived, not copied: a package the script leaves alone is cut by the
// same rule in both images, so it is the same artifact, with the same digest.
var ToolsRules = toolsRules(Seed1Rules)

// toolsReplaced holds the projects of seed1 that seed1/tools.sh builds again.
var toolsReplaced = map[string]string{
	"gnu.org/texinfo": "7.3",
	"perl.org":        "5.44.0",
}

// toolsAdded holds the projects seed1 lacks. Versions are the pins of
// seed1/tools-sources.txt; a test keeps them in step.
var toolsAdded = []Pack1Rule{
	{Project: "gnu.org/autoconf", Version: "2.73",
		Prefixes: []string{"share/autoconf"},
		Globs: []string{
			"bin/autoconf", "bin/autoheader", "bin/autom4te", "bin/autoreconf",
			"bin/autoscan", "bin/autoupdate", "bin/ifnames",
		}},
	{Project: "gnu.org/automake", Version: "1.20",
		Prefixes: []string{"share/automake-1.20", "share/aclocal-1.20", "share/aclocal/README"},
		Globs:    []string{"bin/aclocal", "bin/aclocal-1.20", "bin/automake", "bin/automake-1.20"}},
	{Project: "gnu.org/libtool", Version: "2.6.2",
		Prefixes: []string{
			"share/libtool", "include/ltdl.h", "include/libltdl",
			"share/aclocal/libtool.m4", "share/aclocal/ltargz.m4", "share/aclocal/ltdl.m4",
			"share/aclocal/ltoptions.m4", "share/aclocal/ltsugar.m4",
			"share/aclocal/ltversion.m4", "share/aclocal/lt~obsolete.m4",
		},
		Globs: []string{"bin/libtool", "bin/libtoolize", "bin/libtool-next-version", "lib/libltdl.*"}},
	{Project: "gnu.org/help2man", Version: "1.49.3", Globs: []string{"bin/help2man"}},
	{Project: "freedesktop.org/pkg-config", Version: "0.29.2",
		Prefixes: []string{"share/aclocal/pkg.m4"},
		Globs:    []string{"bin/pkg-config"}},
}

// toolsRules derives the table from base, which it does not modify.
func toolsRules(base []Pack1Rule) []Pack1Rule {
	out := make([]Pack1Rule, 0, len(base)+len(toolsAdded))
	for _, r := range base {
		if v, ok := toolsReplaced[r.Project]; ok {
			r.Version = v
		}
		if r.Project == "gnu.org/bison" {
			r.Prefixes = bisonPrefixes(r.Prefixes)
		}
		// glibc comes last: its patterns are the widest.
		if r.Project == "gnu.org/glibc" {
			out = append(out, toolsAdded...)
		}
		out = append(out, r)
	}
	return out
}

// bisonPrefixes narrows bison's share/aclocal to the one file it has there. It is
// the only owner of that directory in seed1, but not once libtool, pkg-config and
// automake put theirs in it.
func bisonPrefixes(prefixes []string) []string {
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		if p == "share/aclocal" {
			p = "share/aclocal/bison-i18n.m4"
		}
		out = append(out, p)
	}
	return out
}

// RulesNamed returns the ownership table of one kind of image.
func RulesNamed(name string) ([]Pack1Rule, error) {
	switch name {
	case "seed1":
		return Seed1Rules, nil
	case "tools":
		return ToolsRules, nil
	}
	return nil, fmt.Errorf("no ownership table %q: want seed1 or tools", name)
}
