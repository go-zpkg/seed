package seed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// needsX is a program that needs libx.so.
var needsX = packEntry{name: "bin/a", mode: 0o755, data: loadable{needed: []string{"libx.so"}}.String()}

// An entry that has the name of a library and is not one must not pass for it: the
// package would be published without the requirement its program has.
func TestMeasureRequiresCountsOnlyRealLibraries(t *testing.T) {
	lib := loadable{}.String()
	for name, entries := range map[string][]packEntry{
		"text file":      {{name: "lib/libx.so", mode: 0o755, data: "INPUT(-lx)"}},
		"program":        {{name: "lib/libx.so", mode: 0o755, data: loadable{typ: elf.ET_EXEC}.String()}},
		"object file":    {{name: "lib/libx.so", mode: 0o755, data: loadable{typ: elf.ET_REL}.String()}},
		"dangling link":  {{name: "lib/libx.so", link: "libx.so.1"}},
		"link to itself": {{name: "lib/libx.so", link: "libx.so"}},
		"two links in a circle": {
			{name: "lib/libx.so", link: "liby.so"}, {name: "lib/liby.so", link: "libx.so"}},
		"absolute link": {
			{name: "lib/libx.so", link: "/lib/libx.so.1"}, {name: "lib/libx.so.1", mode: 0o755, data: lib}},
		"absolute link that would do as a relative one": {
			{name: "lib/libx.so", link: "/libx.so.1"}, {name: "lib/libx.so.1", mode: 0o755, data: lib}},
		"link out of the package": {
			{name: "lib/libx.so", link: "../../v1/lib/libx.so.1"}, {name: "lib/libx.so.1", mode: 0o755, data: lib}},
		"outside lib":   {{name: "share/libx.so", mode: 0o755, data: lib}},
		"lib is a link": {{name: "lib", link: "share"}, {name: "share/libx.so", mode: 0o755, data: lib}},
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, "ex.org/a", "1", append([]packEntry{needsX}, entries...)...)
		if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), `needs the library libx.so, which no package holds`) {
			t.Errorf("%s: got %v, %v", name, got, err)
		}
	}
}

// A library is found through the links that lead to it inside its package.
func TestMeasureRequiresFollowsLinks(t *testing.T) {
	lib := loadable{}.String()
	chain := func(links int) []packEntry {
		e := []packEntry{{name: fmt.Sprintf("lib/l%d", links), mode: 0o755, data: lib}, {name: "lib/libx.so", link: "l1"}}
		for i := 1; i < links; i++ {
			e = append(e, packEntry{name: fmt.Sprintf("lib/l%d", i), link: fmt.Sprintf("l%d", i+1)})
		}
		return e
	}
	for name, entries := range map[string][]packEntry{
		"soname":       {{name: "lib/libx.so", link: "libx.so.1"}, {name: "lib/libx.so.1", link: "libx.so.1.2"}, {name: "lib/libx.so.1.2", mode: 0o755, data: lib}},
		"other dir":    {{name: "lib64/libx.so", link: "../lib/x/real.so"}, {name: "lib/x/real.so", mode: 0o755, data: lib}},
		"hard link":    {{name: "lib/real.so", mode: 0o755, data: lib}, {name: "lib/libx.so", link: "ex.org/x/v1/lib/real.so", typ: tar.TypeLink}},
		"longest path": chain(maxLinks),
		"through a linked directory": {
			{name: "lib/libx.so", link: "../d/real.so"}, {name: "d", link: "usr/lib"}, {name: "usr/lib/real.so", mode: 0o755, data: lib}},
		"up from a linked directory": {
			{name: "lib/libx.so", link: "d/../real.so"}, {name: "lib/d", link: "../share/deep/dir"},
			{name: "share/deep/dir/y", mode: 0o644, data: "y"}, {name: "share/deep/real.so", mode: 0o755, data: lib}},
		"hard link to a link": {
			{name: "lib/real.so", mode: 0o755, data: lib}, {name: "lib/y.so", link: "real.so"},
			{name: "lib/libx.so", link: "ex.org/x/v1/lib/y.so", typ: tar.TypeLink}},
		"many hard links": hardChain(3*maxLinks, lib),
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, "ex.org/x", "1", entries...)
		writeTarPack(t, dir, "ex.org/a", "1", needsX)
		got, err := measure(t, dir)
		if want := []string{"ex.org/x"}; err != nil || !reflect.DeepEqual(got["ex.org/a"], want) {
			t.Errorf("%s: got %v, %v, want %v", name, got["ex.org/a"], err, want)
		}
	}
	dir := t.TempDir()
	writeTarPack(t, dir, "ex.org/x", "1", chain(maxLinks+1)...)
	writeTarPack(t, dir, "ex.org/a", "1", needsX)
	if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), "which no package holds") {
		t.Errorf("a chain of %d links: %v, %v", maxLinks+1, got, err)
	}
}

// hardChain is lib/libx.so at the end of n hard links, each to the one before.
func hardChain(n int, lib string) []packEntry {
	e := []packEntry{{name: "lib/h0", mode: 0o755, data: lib}}
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("lib/h%d", i)
		if i == n {
			name = "lib/libx.so"
		}
		e = append(e, packEntry{name: name, link: fmt.Sprintf("ex.org/x/v1/lib/h%d", i-1), typ: tar.TypeLink})
	}
	return e
}

// ".." after a link to a directory is the parent of the directory the link leads to,
// as the kernel reads it, and not the one the name spells.
func TestMeasureRequiresReadsParentsAsTheKernelDoes(t *testing.T) {
	lib := loadable{}.String()
	dir := t.TempDir()
	writeTarPack(t, dir, "ex.org/x", "1",
		packEntry{name: "lib/libx.so", link: "d/../real.so"}, packEntry{name: "lib/d", link: "../share/deep/dir"},
		packEntry{name: "share/deep/dir/y", mode: 0o644, data: "y"}, packEntry{name: "lib/real.so", mode: 0o755, data: lib})
	writeTarPack(t, dir, "ex.org/a", "1", needsX)
	if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), "which no package holds") {
		t.Errorf("got %v, %v", got, err)
	}
}

// A script outside the directories where programs run counts once a link in one of
// them leads to it.
func TestMeasureRequiresReadsLinkedScripts(t *testing.T) {
	script := func(line string) packEntry {
		return packEntry{name: "share/x.sh", mode: 0o755, data: line + "\n"}
	}
	link := packEntry{name: "bin/x", link: "../share/x.sh"}
	for name, c := range map[string]struct {
		entries []packEntry
		want    []string
		err     string
	}{
		"linked":              {[]packEntry{script("#!/usr/bin/env tool"), link}, []string{"ex.org/t"}, ""},
		"through two links":   {[]packEntry{script("#!/usr/bin/env tool"), {name: "bin/x", link: "../share/y"}, {name: "share/y", link: "x.sh"}}, []string{"ex.org/t"}, ""},
		"not linked":          {[]packEntry{script("#!/usr/bin/env tool")}, nil, ""},
		"linked from share":   {[]packEntry{script("#!/usr/bin/env tool"), {name: "share/y", link: "x.sh"}}, nil, ""},
		"shell":               {[]packEntry{script("#!/bin/sh"), link}, nil, ""},
		"foreign":             {[]packEntry{script("#!/usr/bin/perl"), link}, nil, `bin/x: the interpreter line "#!/usr/bin/perl" is neither`},
		"foreign, not linked": {[]packEntry{script("#!/usr/bin/perl")}, nil, ""},
		"linked from sbin":    {[]packEntry{script("#!/usr/bin/env tool"), {name: "sbin/x", link: "../share/x.sh"}}, []string{"ex.org/t"}, ""},
		"linked from libexec": {[]packEntry{script("#!/usr/bin/env tool"), {name: "libexec/x", link: "../share/x.sh"}}, []string{"ex.org/t"}, ""},
		"through a linked directory": {
			[]packEntry{script("#!/usr/bin/env tool"), {name: "bin/x", link: "../d/x.sh"}, {name: "d", link: "share"}}, []string{"ex.org/t"}, ""},
		"bin is a link": {[]packEntry{script("#!/usr/bin/env tool"), {name: "bin", link: "share"}}, nil, `the link bin -> "share" leads to no file of the package`},
		"hard link in bin": {
			[]packEntry{script("#!/usr/bin/env tool"), {name: "bin/x", link: "ex.org/a/v1/share/x.sh", typ: tar.TypeLink}}, []string{"ex.org/t"}, ""},
		"hard link, then a link": {
			[]packEntry{script("#!/usr/bin/env tool"), {name: "share/y", link: "ex.org/a/v1/share/x.sh", typ: tar.TypeLink}, {name: "bin/x", link: "../share/y"}},
			[]string{"ex.org/t"}, ""},
		"not executable": {[]packEntry{{name: "share/x.sh", mode: 0o644, data: "#!/usr/bin/env tool\n"}, link}, nil, ""},
		"line cut short": {
			[]packEntry{script("#!/usr/bin/env " + strings.Repeat("x", maxShebang)), link}, nil, "bin/x: "},
		"nowhere": {[]packEntry{link}, nil, `the link bin/x -> "../share/x.sh" leads to no file of the package`},
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, "ex.org/t", "1", packEntry{name: "bin/tool", mode: 0o755, data: loadable{}.String()})
		writeTarPack(t, dir, "ex.org/a", "1", c.entries...)
		got, err := measure(t, dir)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v, want %q", name, err, c.err)
			}
			continue
		}
		if err != nil || len(got["ex.org/a"]) != len(c.want) || len(c.want) > 0 && !reflect.DeepEqual(got["ex.org/a"], c.want) {
			t.Errorf("%s: got %v, %v, want %v", name, got["ex.org/a"], err, c.want)
		}
	}
}

// A package's own library, in a directory below lib that its programs name by
// themselves, is its own; another package cannot count on it.
func TestMeasureRequiresOfAPrivateLibrary(t *testing.T) {
	private := packEntry{name: "lib/private/libx.so", mode: 0o755, data: loadable{}.String()}
	dir := t.TempDir()
	writeTarPack(t, dir, "ex.org/a", "1", needsX, private)
	if got, err := measure(t, dir); err != nil || len(got["ex.org/a"]) != 0 {
		t.Errorf("its own: %v, %v", got, err)
	}
	dir = t.TempDir()
	writeTarPack(t, dir, "ex.org/x", "1", private)
	writeTarPack(t, dir, "ex.org/a", "1", needsX)
	if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), "which no package holds") {
		t.Errorf("of another package: %v, %v", got, err)
	}
}

// A dangling link in bin offers no program, and the package that has it is refused.
func TestMeasureRequiresOfADanglingProgram(t *testing.T) {
	script := packEntry{name: "bin/s", mode: 0o755, data: "#!/usr/bin/env perl\n"}
	dir := t.TempDir()
	writeTarPack(t, dir, "ex.org/a", "1", script, packEntry{name: "bin/perl", link: "perl5"})
	if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), `the link bin/perl -> "perl5" leads to no file of the package`) {
		t.Errorf("dangling: %v, %v", got, err)
	}
	dir = t.TempDir()
	writeTarPack(t, dir, "ex.org/a", "1", script, packEntry{name: "bin/perl", link: "perl5"}, packEntry{name: "bin/perl5", mode: 0o755, data: "x"})
	if got, err := measure(t, dir); err != nil || len(got["ex.org/a"]) != 0 {
		t.Errorf("linked: %v, %v", got, err)
	}
}

func TestMeasureRequiresRefusesEntries(t *testing.T) {
	file := packEntry{name: "lib/x", mode: 0o644, data: "x"}
	for name, c := range map[string]struct {
		entries []packEntry
		want    string
	}{
		"pipe":              {[]packEntry{{name: "lib/x", typ: tar.TypeFifo}}, `the entry "ex.org/a/v1/lib/x" is of type '6'`},
		"device":            {[]packEntry{{name: "lib/x", typ: tar.TypeChar}}, "is of type '3'"},
		"newline":           {[]packEntry{{name: "lib/x\nPACK ok", mode: 0o644}}, `the entry "ex.org/a/v1/lib/x\nPACK ok" has a control character`},
		"file twice":        {[]packEntry{file, file}, `the entry "ex.org/a/v1/lib/x" is there twice`},
		"link after a file": {[]packEntry{file, {name: "lib/x", link: "y"}}, "is there twice"},
		"file after a link": {[]packEntry{{name: "lib/x", link: "y"}, file}, "is there twice"},
		"hard link to nothing": {
			[]packEntry{{name: "lib/x", link: "ex.org/a/v1/lib/y", typ: tar.TypeLink}}, "which no entry before it is"},
		"hard link to a later entry": {
			[]packEntry{{name: "lib/a", link: "ex.org/a/v1/lib/x", typ: tar.TypeLink}, file}, "which no entry before it is"},
		"hard link named from inside the package": {
			[]packEntry{file, {name: "lib/y", link: "lib/x", typ: tar.TypeLink}}, `to "lib/x", which is not under ex.org/a/v1/`},
		"hard link that climbs out": {
			[]packEntry{file, {name: "lib/y", link: "ex.org/a/v1/../v2/lib/x", typ: tar.TypeLink}}, `has a ".." in its name or in its hard link target "ex.org/a/v1/../v2/lib/x"`},
		"hard link that climbs from a link": {
			[]packEntry{file, {name: "s", link: "/etc"}, {name: "lib/y", link: "ex.org/a/v1/s/../lib/x", typ: tar.TypeLink}}, `has a ".."`},
		"hard link that ends by climbing": {
			[]packEntry{file, {name: "lib/y", link: "ex.org/a/v1/lib/x/d/..", typ: tar.TypeLink}}, `has a ".."`},
		"file that climbs from a link": {
			[]packEntry{{name: "s", link: "/etc"}, {name: "s/../lib/x", mode: 0o644, data: "x"}}, `the entry "ex.org/a/v1/s/../lib/x" has a ".."`},
		"link that climbs from a link": {
			[]packEntry{{name: "s", link: "/etc"}, {name: "s/../lib/x", link: "y"}}, `has a ".."`},
		"directory that climbs": {
			[]packEntry{{name: "s/../lib/", mode: 0o755, typ: tar.TypeDir}}, `has a ".."`},
		"entry under a file": {
			[]packEntry{{name: "lib", mode: 0o644, data: "x"}, file}, "lib is both a file and a directory"},
		"file where an entry's directory is": {
			[]packEntry{file, {name: "lib", mode: 0o644, data: "x"}}, "lib is both a file and a directory"},
		"entry under a link": {
			[]packEntry{{name: "lib", link: "share"}, file}, "lib is both a link and a directory"},
		"link where an entry's directory is": {
			[]packEntry{file, {name: "lib", link: "share"}}, "lib is both a link and a directory"},
		"target too long": {
			[]packEntry{{name: "lib/x", link: strings.Repeat("y", maxPath+1)}}, "ex.org/a/v1/lib/x"},
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, "ex.org/a", "1", c.entries...)
		if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), c.want) || got != nil {
			t.Errorf("%s: got %v, %v, want %q", name, got, err, c.want)
		}
	}
}

// A name too long is refused for its length, whatever else is wrong with the
// entry: the other refusals show the name whole.
func TestMeasureRequiresRefusesLongNamesBriefly(t *testing.T) {
	long := strings.Repeat("y", 1<<16)
	const want = "has a name or a target of more than 4096 bytes"
	for name, c := range map[string]struct {
		project string
		entry   packEntry
	}{
		"type":              {"ex.org/a", packEntry{name: long, typ: tar.TypeFifo}},
		"directory":         {"ex.org/a", packEntry{name: long, mode: 0o755, typ: tar.TypeDir}},
		"climbing name":     {"ex.org/a", packEntry{name: "../" + long, mode: 0o644}},
		"climbing target":   {"ex.org/a", packEntry{name: "x", link: "../" + long, typ: tar.TypeLink}},
		"other package":     {"ex.org/b", packEntry{name: long, mode: 0o644}},
		"control character": {"ex.org/a", packEntry{name: long + "\n", mode: 0o644}},
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, c.project, "1", c.entry)
		file := filepath.Join(dir, filepath.FromSlash(c.project), "v1.tar.gz")
		_, err := MeasureRequires([]PackFile{{Project: "ex.org/a", Version: "1", Path: file}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %.1000v, want %q", name, err, want)
		} else if len(err.Error()) > 1000 {
			t.Errorf("%s: the refusal is %d bytes long", name, len(err.Error()))
		}
	}
}

// Only a whole ".." component climbs: a name that merely holds dots is a name.
func TestMeasureRequiresTakesNamesWithDots(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "ex.org/a", "1",
		packEntry{name: "lib/a..b", mode: 0o644, data: "x"},
		packEntry{name: "lib/..x", mode: 0o644, data: "x"},
		packEntry{name: "lib/x..", mode: 0o644, data: "x"},
		packEntry{name: "lib/...", mode: 0o644, data: "x"},
		packEntry{name: "lib/y", link: "ex.org/a/v1/lib/a..b", typ: tar.TypeLink})
	if _, err := measure(t, dir); err != nil {
		t.Error(err)
	}
}

// What a package has kept in memory for its names is bounded, entries and needed
// libraries alike.
func TestMeasureRequiresBoundsTheNames(t *testing.T) {
	n := newPackNeeds()
	n.names = maxNames - 64 - 3
	if err := n.spend("abc"); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if err := n.spend(""); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("over the limit: %v", err)
	}
	h := &tar.Header{Name: "r/a", Linkname: "b", Typeflag: tar.TypeSymlink}
	if err := n.record("r/", "a", h); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("an entry over the limit: %v", err)
	}
	n.names = maxNames - 64 - len("r/a") // room for the name, not for the target
	if err := n.record("r/", "a", h); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("a target over the limit: %v", err)
	}
	n.names = maxNames - 64 - len("r/a"+"b")
	if err := n.record("r/", "a", h); err != nil {
		t.Errorf("a target at the limit: %v", err)
	}
	n.names = maxNames
	data := loadable{needed: []string{"libx.so"}}.String()
	if err := n.readFile("bin/a", &tar.Header{Size: 1}, strings.NewReader(data)); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("a needed library over the limit: %v", err)
	}
	// Kept for the links that may lead to it, whether or not it can be read.
	// There is room for an empty name and no more: the text itself must count.
	for _, line := range []string{"#!/usr/bin/env tool\n", "#!/usr/bin/perl\n"} {
		n.names = maxNames - 64
		h := &tar.Header{Size: int64(len(line)), Mode: 0o755}
		if err := n.readFile("share/x.sh", h, strings.NewReader(line)); err == nil || !strings.Contains(err.Error(), "bytes of names") {
			t.Errorf("%q over the limit: %v", line, err)
		}
	}
}

// drop removes the entries of a dynamic table that have the tag.
func drop(tag elf.DynTag) func([]elf.Dyn64) []elf.Dyn64 {
	return func(dyn []elf.Dyn64) (kept []elf.Dyn64) {
		for _, d := range dyn {
			if d.Tag != int64(tag) {
				kept = append(kept, d)
			}
		}
		return kept
	}
}

// again appends a copy of the segments of type typ.
func again(typ elf.ProgType) func([]elf.Prog64) []elf.Prog64 {
	return func(progs []elf.Prog64) []elf.Prog64 {
		for _, p := range progs {
			if p.Type == uint32(typ) {
				return append(progs, p)
			}
		}
		return progs
	}
}

// notes pads the program headers to k with segments the loader ignores.
func notes(k int) func([]elf.Prog64) []elf.Prog64 {
	return func(progs []elf.Prog64) []elf.Prog64 {
		for len(progs) < k {
			progs = append(progs, elf.Prog64{Type: uint32(elf.PT_NOTE)})
		}
		return progs
	}
}

// table pads a dynamic table to k entries.
func table(k int) func([]elf.Dyn64) []elf.Dyn64 {
	return func(dyn []elf.Dyn64) []elf.Dyn64 {
		pad := make([]elf.Dyn64, k-len(dyn))
		for i := range pad {
			pad[i].Tag = int64(elf.DT_DEBUG)
		}
		return append(pad, dyn...)
	}
}

// load appends a loaded segment.
func load(vaddr, filesz, memsz uint64) func([]elf.Prog64) []elf.Prog64 {
	return func(progs []elf.Prog64) []elf.Prog64 {
		return append(progs, elf.Prog64{Type: uint32(elf.PT_LOAD), Vaddr: vaddr, Filesz: filesz, Memsz: memsz})
	}
}

// at moves what is loaded up by vaddr, then applies progs.
func (l loadable) at(vaddr uint64, progs func([]elf.Prog64) []elf.Prog64) loadable {
	l.progs = func(p []elf.Prog64) []elf.Prog64 {
		for i := range p {
			p[i].Vaddr += vaddr
		}
		return progs(p)
	}
	l.dyn = func(d []elf.Dyn64) []elf.Dyn64 {
		for i := range d {
			if d[i].Tag == int64(elf.DT_STRTAB) {
				d[i].Val += vaddr
			}
		}
		return d
	}
	return l
}

// entry puts one more entry at the head of a dynamic table.
func entry(tag elf.DynTag, val uint64) func([]elf.Dyn64) []elf.Dyn64 {
	return func(dyn []elf.Dyn64) []elf.Dyn64 {
		return append([]elf.Dyn64{{Tag: int64(tag), Val: val}}, dyn...)
	}
}

func TestReadELFRefusesWhatTheLoaderCannotRead(t *testing.T) {
	x := []string{"libx.so"}
	const shared = "is in a loaded segment that shares a page with another"
	for name, c := range map[string]struct {
		file loadable
		want string
	}{
		"two dynamic segments": {loadable{needed: x, progs: again(elf.PT_DYNAMIC)}, "two dynamic segments"},
		"overlapping segments": {loadable{needed: x, progs: again(elf.PT_LOAD)}, "the dynamic segment: the address "},
		"no end mark":          {loadable{needed: x, dyn: drop(elf.DT_NULL)}, "a dynamic segment without its end mark"},
		"no string table":      {loadable{needed: x, dyn: drop(elf.DT_STRTAB)}, "needs libraries and has no string table"},
		"large table":          {loadable{needed: x, dyn: table(maxDynamic/16 + 1)}, "a dynamic segment of 65552 bytes, more than 65536"},
		"many segments":        {loadable{needed: x, progs: notes(maxSegments + 1)}, "129 program headers, more than 128"},
		"endless name":         {loadable{needed: []string{strings.Repeat("l", maxSoname+1)}}, "has no end within 256 bytes"},
		"unloaded table": {loadable{needed: x, progs: func(p []elf.Prog64) []elf.Prog64 {
			p[0].Vaddr = 1 << 40
			return p
		}}, "the dynamic segment: the address 0x10000000000 is in no loaded segment"},
		"table past the end": {loadable{needed: x, progs: func(p []elf.Prog64) []elf.Prog64 {
			p[0].Vaddr, p[1].Filesz, p[1].Memsz = 1<<20, 1<<21, 1<<21
			return p
		}}, "the dynamic segment: EOF"},
		"shared page":                    {loadable{needed: x, progs: load(0xff0, 1, 1)}, shared},
		"page shared in memory":          {loadable{needed: x}.at(0x1000, load(0, 1, 0x1001)), shared},
		"page shared by the file":        {loadable{needed: x}.at(0x1000, load(0, 0x1001, 1)), shared},
		"segment past the end of memory": {loadable{needed: x, progs: load(^uint64(0), 0, 2)}, shared},
		"filter":                         {loadable{needed: x, dyn: entry(elf.DT_FILTER, 1)}, "with the entry DT_FILTER, which is not supported"},
		"auxiliary filter":               {loadable{needed: x, dyn: entry(elf.DT_AUXILIARY, 1)}, "with the entry DT_AUXILIARY, which is not supported"},
		"audit":                          {loadable{needed: x, dyn: entry(elf.DT_AUDIT, 1)}, "with the entry DT_AUDIT, which is not supported"},
		"audit of dependencies":          {loadable{needed: x, dyn: entry(elf.DT_DEPAUDIT, 1)}, "with the entry DT_DEPAUDIT, which is not supported"},
	} {
		if err := readOne(t, strings.NewReader(c.file.String())); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// The header is long enough and names few segments, so only debug/elf objects.
func TestReadELFRefusesAnUnknownClass(t *testing.T) {
	file := []byte(loadable{needed: []string{"libx.so"}}.String())
	file[elf.EI_CLASS] = 9
	if err := readOne(t, bytes.NewReader(file)); err == nil || !strings.Contains(err.Error(), "unknown ELF class") {
		t.Errorf("an unknown class: %v", err)
	}
}

func TestReadELFAcceptsTheLimits(t *testing.T) {
	long := strings.Repeat("l", maxSoname)
	for name, f := range map[string]loadable{
		"segments":                   {needed: []string{long}, progs: notes(maxSegments)},
		"table":                      {needed: []string{long}, dyn: table(maxDynamic / 16)},
		"fixed address":              {needed: []string{long}, typ: elf.ET_EXEC},
		"last string table":          {needed: []string{long}, dyn: entry(elf.DT_STRTAB, 1<<40)},
		"loaded higher":              loadable{needed: []string{long}}.at(0x1000, notes(0)),
		"segment on the page after":  {needed: []string{long}, progs: load(0x1000, 1, 1)},
		"segment on the page before": loadable{needed: []string{long}}.at(0x1000, load(0, 0x1000, 0x1000)),
		"empty segment":              {needed: []string{long}, progs: load(0x10, 0, 0)},
	} {
		n := newPackNeeds()
		if err := n.readELF("bin/a", strings.NewReader(f.String())); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if want := map[string]string{long: "bin/a"}; !reflect.DeepEqual(n.needLib, want) {
			t.Errorf("%s: needs %v", name, n.needLib)
		}
	}
	// A dynamic table that needs nothing has no use for a string table.
	free := loadable{needed: []string{"libx.so"}, dyn: func(d []elf.Dyn64) []elf.Dyn64 { return drop(elf.DT_STRTAB)(drop(elf.DT_NEEDED)(d)) }}
	if err := readOne(t, strings.NewReader(free.String())); err != nil {
		t.Errorf("a table that needs nothing: %v", err)
	}
}

// phdr appends a segment that says where the program headers are in memory: by
// away from where they really are. They end the first loaded segment.
func phdr(by uint64) func([]elf.Prog64) []elf.Prog64 {
	return func(progs []elf.Prog64) []elf.Prog64 {
		var at uint64
		for _, p := range progs {
			if p.Type == uint32(elf.PT_LOAD) {
				at = p.Vaddr + p.Filesz - 56*uint64(len(progs)+1)
				break
			}
		}
		return append(progs, elf.Prog64{Type: uint32(elf.PT_PHDR), Vaddr: at + by})
	}
}

// The loader reads the program headers again in memory. What it would find there
// must be what the file has.
func TestReadELFReadsTheProgramHeadersTheLoaderReads(t *testing.T) {
	// first puts a loaded segment before the others.
	first := func(p elf.Prog64) func([]elf.Prog64) []elf.Prog64 {
		p.Type = uint32(elf.PT_LOAD)
		return func(progs []elf.Prog64) []elf.Prog64 { return append([]elf.Prog64{p}, progs...) }
	}
	const elsewhere = 1 << 20 // in the file, far from the headers
	for name, c := range map[string]struct {
		progs func([]elf.Prog64) []elf.Prog64
		want  string // "" is accepted
	}{
		"in the only segment":  {notes(0), ""},
		"where they say":       {phdr(0), ""},
		"not where they say":   {phdr(8), "the program headers: they are at "},
		"other segment apart":  {load(0x10000, 1, 1), ""},
		"same distance":        {first(elf.Prog64{Off: elsewhere, Vaddr: elsewhere, Filesz: 8, Memsz: 8}), ""},
		"moved from the first": {first(elf.Prog64{Off: elsewhere, Vaddr: 2 * elsewhere, Filesz: 8, Memsz: 8}), "their address depends on the kernel"},
		"in two segments":      {load(elsewhere, 0x1000, 0x1000), "their address depends on the kernel"},
		"hidden by another": {func(p []elf.Prog64) []elf.Prog64 {
			return append(p, elf.Prog64{Type: uint32(elf.PT_LOAD), Off: elsewhere, Filesz: 0x1000, Memsz: 0x1000})
		}, "is in two loaded segments"},
		"hidden by zeros": {load(0, 0, 0x1000), "shares a page with another"},
		"in no segment": {func(p []elf.Prog64) []elf.Prog64 {
			p[1].Filesz, p[1].Memsz = 64, 64
			return p
		}, "no loaded segment holds them"},
		"cut by the end of the segment": {func(p []elf.Prog64) []elf.Prog64 {
			p[1].Filesz--
			return p
		}, "the loaded segment ends before they do"},
	} {
		err := readOne(t, strings.NewReader(loadable{interp: loader, progs: c.progs}.String()))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// Segments that are apart with pages of 4 KiB share one of 64 KiB, which only
// some machines have.
func TestReadELFCountsTheLargestPageOfTheMachine(t *testing.T) {
	for _, c := range []struct {
		machine elf.Machine
		vaddr   uint64
		ok      bool
	}{
		{elf.EM_X86_64, 0x1000, true},
		{elf.EM_386, 0x1000, true},
		{elf.EM_AARCH64, 0x1000, false},
		{elf.EM_AARCH64, 0xffff, false},
		{elf.EM_AARCH64, 0x10000, true},
		{elf.EM_PPC64, 0x1000, false},
	} {
		b := []byte(loadable{needed: []string{"libx.so"}, progs: load(c.vaddr, 1, 1)}.String())
		binary.LittleEndian.PutUint16(b[18:], uint16(c.machine)) // e_machine
		err := readOne(t, bytes.NewReader(b))
		if c.ok && err != nil || !c.ok && (err == nil || !strings.Contains(err.Error(), "shares a page with another")) {
			t.Errorf("%v, a segment at %#x: %v, want accepted %v", c.machine, c.vaddr, err, c.ok)
		}
	}
}

// The segments decide, as they do for the loader: sections that tell another
// story, or that point nowhere, change nothing.
func TestReadELFIgnoresTheSections(t *testing.T) {
	b := []byte(loadable{needed: []string{"libx.so"}}.String())
	binary.LittleEndian.PutUint64(b[40:], 1<<50) // e_shoff
	n := newPackNeeds()
	if err := n.readELF("bin/a", bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	if _, ok := n.needLib["libx.so"]; !ok {
		t.Errorf("needs %v", n.needLib)
	}
}

// big32 is a 32-bit big-endian library that needs name.
func big32(name string, more ...elf.Prog32) []byte {
	const ehsize, phsize = 52, 32
	be := binary.BigEndian
	strs := uint32(ehsize + (2+len(more))*phsize)
	text := append([]byte{0}, name+"\x00"...)
	// Two null entries: a reader that takes 64-bit words then finds a wrong
	// answer in the table, rather than running off its end.
	dyn := []elf.Dyn32{{Tag: int32(elf.DT_NEEDED), Val: 1}, {Tag: int32(elf.DT_STRTAB), Val: strs}, {Tag: int32(elf.DT_NULL)}, {Tag: int32(elf.DT_NULL)}}
	at := strs + uint32(len(text))
	size := uint32(8 * len(dyn))
	h := elf.Header32{
		Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_PPC), Version: 1, Phoff: ehsize, Ehsize: ehsize,
		Phentsize: phsize, Phnum: uint16(2 + len(more)), Shoff: 1 << 30, Shentsize: 40, Shnum: 7, Shstrndx: 6,
	}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA], h.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS32), byte(elf.ELFDATA2MSB), 1
	var out bytes.Buffer
	binary.Write(&out, be, h)
	binary.Write(&out, be, append([]elf.Prog32{
		{Type: uint32(elf.PT_LOAD), Filesz: at + size, Memsz: at + size},
		{Type: uint32(elf.PT_DYNAMIC), Off: at, Vaddr: at, Filesz: size, Memsz: size},
	}, more...))
	out.Write(text)
	binary.Write(&out, be, dyn)
	return out.Bytes()
}

func TestReadELF32BigEndian(t *testing.T) {
	n := newPackNeeds()
	if err := n.readELF("lib/liba.so", bytes.NewReader(big32("libx.so"))); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"libx.so": "lib/liba.so"}; !reflect.DeepEqual(n.needLib, want) || !n.files["lib/liba.so"] {
		t.Errorf("needs %v, files %v", n.needLib, n.files)
	}
	many := big32("libx.so")
	binary.BigEndian.PutUint16(many[44:], maxSegments+1)
	if err := readOne(t, bytes.NewReader(many)); err == nil || !strings.Contains(err.Error(), "129 program headers") {
		t.Errorf("too many segments: %v", err)
	}
	// With a loader, the program headers are looked for in memory too. The loader
	// has the name of the library, which follows the four headers and a zero.
	program := func(says uint32) error {
		return readOne(t, bytes.NewReader(big32("libx.so",
			elf.Prog32{Type: uint32(elf.PT_INTERP), Off: 52 + 4*32 + 1, Filesz: 7},
			elf.Prog32{Type: uint32(elf.PT_PHDR), Off: 52, Vaddr: says})))
	}
	if err := program(52); err != nil {
		t.Errorf("program headers where they say: %v", err)
	}
	if err := program(53); err == nil || !strings.Contains(err.Error(), "they are at 0x34 and say 0x35") {
		t.Errorf("program headers elsewhere: %v", err)
	}
}

// The links of a package are followed for a bounded work, whatever their number.
func TestFollowBoundsItsWork(t *testing.T) {
	n := newPackNeeds()
	n.files["lib/x"], n.dirs["lib"] = true, true
	n.links["lib/y"] = "x"
	if got := n.follow("lib/x"); got != "lib/x" || n.walked != 0 {
		t.Fatalf("a file: got %q for %d bytes", got, n.walked)
	}
	if got := n.follow("lib/y"); got != "lib/x" || n.walkErr != nil {
		t.Fatalf("got %q, %v", got, n.walkErr)
	}
	// Each step costs the path so far and what is left: "." and "lib/y", then
	// "lib" and "y", then "lib" and "x".
	const work = 6 + 4 + 4
	if n.walked != work {
		t.Fatalf("the work is %d bytes, want %d", n.walked, work)
	}
	again := func(walked int) {
		clear(n.leads)
		n.walked, n.walkErr = walked, nil
	}
	again(maxWalked - work)
	if err := n.offer(); err != nil || n.follow("lib/y") != "lib/x" {
		t.Errorf("at the limit: got %q, %v", n.follow("lib/y"), err)
	}
	if n.walked != maxWalked || n.walkErr != nil {
		t.Errorf("walked before: %d bytes more, %v", n.walked-maxWalked, n.walkErr)
	}
	again(maxWalked - work + 1)
	if err := n.offer(); err == nil || !strings.Contains(err.Error(), "bytes of paths to follow") {
		t.Errorf("past the limit: got %v", err)
	}
	n.walked = 0
	if n.follow("lib"); n.walkErr == nil {
		t.Error("the refusal is forgotten by the next path")
	}
	again(maxWalked - work + 1) // no link here runs anything: only offer can refuse
	if err := n.settle(); err == nil || !strings.Contains(err.Error(), "bytes of paths to follow") {
		t.Errorf("settle past the limit: got %v", err)
	}
}

// Where a link leads is kept, so it counts as a name: links of a few bytes that go
// through one shared link would otherwise each keep a path of thousands.
func TestFollowCountsWhatItKeeps(t *testing.T) {
	n := newPackNeeds()
	n.dirs["lib"], n.links["lib/y"] = true, "x"
	n.names = maxNames - 64 - len("lib/y"+"lib/x")
	if err := n.offer(); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	clear(n.leads)
	n.names = maxNames - 64 - len("lib/y"+"lib/x") + 1
	if err := n.offer(); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("past the limit: got %v", err)
	}

	n = newPackNeeds()
	long := "d"
	for len(long) < maxPath-300 {
		n.dirs[long] = true
		long += "/" + strings.Repeat("d", 200)
	}
	n.dirs[long], n.dirs["lib"] = true, true
	n.links["s"] = long
	for i := range 2 * maxNames / len(long) {
		n.links[fmt.Sprintf("lib/%d", i)] = "../s/x"
	}
	if err := n.offer(); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("short links to a long path: got %v", err)
	}
	if kept := len(n.leads) * len(long); kept > maxNames+len(long) {
		t.Errorf("%d bytes of paths kept", kept)
	}
}

// The links that run something are followed under the same bound, and a refusal
// says that it is the bound, not that the link leads nowhere.
func TestLinkedScriptsBoundsItsWork(t *testing.T) {
	n := newPackNeeds()
	n.files["bin/x"], n.dirs["bin"] = false, true
	n.links["bin/y"] = "x"
	if err := n.linkedScripts(); err != nil {
		t.Fatal(err)
	}
	const work = 6 + 4 + 4 // as in TestFollowBoundsItsWork
	if n.walked != work {
		t.Fatalf("the work is %d bytes, want %d", n.walked, work)
	}
	clear(n.leads)
	n.walked = maxWalked - work
	if err := n.linkedScripts(); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	clear(n.leads)
	n.walked = maxWalked - work + 1
	if err := n.linkedScripts(); err == nil || !strings.Contains(err.Error(), "bytes of paths to follow") {
		t.Errorf("past the limit: got %v", err)
	}
}

// Only a file of the package is something a name can resolve to.
func TestResolveFindsOnlyFiles(t *testing.T) {
	n := newPackNeeds()
	n.files["lib/x"], n.files["lib/t"], n.dirs["lib"] = true, false, true
	n.links["lib/y"], n.links["up"], n.links["lib/gone"], n.links["lib/z"] = "x", "lib", "none", "t"
	if err := n.offer(); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string][2]bool{
		"lib/x": {true, true}, "lib/y": {true, true}, "lib/t": {false, true}, "lib/z": {false, true},
		"lib": {}, "up": {}, "lib/gone": {}, "lib/none": {},
	} {
		if shared, ok := n.resolve(rel); shared != want[0] || ok != want[1] {
			t.Errorf("%s: got %v, %v, want %v", rel, shared, ok, want)
		}
	}
}

// A path leads nowhere when the kernel would not get to its end: above the package,
// or through something that is not a directory of it, even if ".." comes next.
func TestWalkStopsWhereTheKernelDoes(t *testing.T) {
	n := newPackNeeds()
	n.files["lib/x"], n.dirs["lib"] = true, true
	n.links["up"], n.links["lib/out"], n.links["lib/gone"] = "../lib/x", "../../lib/x", "none/../x"
	n.links["lib/file"], n.links["lib/in"] = "x/../x", "../lib/x"
	for rel, want := range map[string]string{
		"lib/x": "lib/x", "lib/in": "lib/x", "lib/../lib/x": "lib/x",
		"../lib/x": "", "up": "", "lib/out": "",
		"none/../lib/x": "", "lib/gone": "", "lib/file": "",
	} {
		if got, err := n.walk(rel); got != want || err != nil {
			t.Errorf("%s: got %q, %v, want %q", rel, got, err, want)
		}
	}
}

// The directories of a package count against the bound on names, whether an entry
// is one or is only below them.
func TestDirectoriesCountAsNames(t *testing.T) {
	n := newPackNeeds()
	n.names = maxNames - 64 - len("a/b")
	if err := n.addDirs("a/b"); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("a directory above, over the limit: %v", err)
	}
	n = newPackNeeds()
	h := &tar.Header{Name: "r/a/b", Typeflag: tar.TypeReg}
	n.names = maxNames - 64 - len(h.Name)
	if err := n.record("r/", "a/b", h); err == nil || !strings.Contains(err.Error(), "bytes of names") {
		t.Errorf("the directory of an entry, over the limit: %v", err)
	}
	// A few entries, none too long, can stand for thousands of directories, each
	// with its path.
	dir := t.TempDir()
	var deep []packEntry
	for _, top := range []string{"a/", "b/", "c/", "d/", "e/"} {
		deep = append(deep, packEntry{name: top + strings.Repeat("d/", 2000), mode: 0o755, typ: tar.TypeDir})
	}
	writeTarPack(t, dir, "ex.org/a", "1", deep...)
	if got, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), "bytes of names") || got != nil {
		t.Errorf("deep directories: %v, %v", got, err)
	}
}

// A hard link is kept as a script only when the file it names is one.
func TestHardLinkKeepsOnlyScripts(t *testing.T) {
	n := newPackNeeds()
	n.files["share/data"], n.files["share/x.sh"] = false, false
	n.scripts["share/x.sh"] = script{program: "tool"}
	for _, l := range [][2]string{{"share/a", "r/share/data"}, {"share/b", "r/share/x.sh"}} {
		if err := n.hardLink("r/", l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
	if s, ok := n.scripts["share/a"]; ok {
		t.Errorf("a link to plain data is kept as the script %v", s)
	}
	if n.scripts["share/b"].program != "tool" {
		t.Errorf("a link to a script: got %v", n.scripts["share/b"])
	}
}

// A name and a target of maxPath bytes are still taken.
func TestRecordTakesTheLongestPath(t *testing.T) {
	const root = "ex.org/a/v1/"
	rel := "lib/" + strings.Repeat("x", maxPath-len(root)-4)
	h := &tar.Header{Typeflag: tar.TypeSymlink, Name: root + rel, Linkname: strings.Repeat("y", maxPath)}
	if err := newPackNeeds().record(root, rel, h); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	h.Name += "x"
	if err := newPackNeeds().record(root, rel+"x", h); err == nil || !strings.Contains(err.Error(), "of more than 4096 bytes") {
		t.Errorf("past the limit: %v", err)
	}
}

// readNeeds has the same limit, ahead of its own refusals.
func TestReadNeedsTakesTheLongestPath(t *testing.T) {
	name := "lib/" + strings.Repeat("x", maxPath-len("ex.org/a/v1/")-4)
	target := strings.Repeat("y", maxPath)
	for _, c := range []struct {
		what, name, target string
		refused            bool
	}{
		{"at the limit", name, target, false},
		{"a longer name", name + "x", target, true},
		{"a longer target", name, target + "y", true},
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: c.name, link: c.target})
		_, err := readNeeds(PackFile{Project: "ex.org/a", Version: "1", Path: filepath.Join(dir, "ex.org", "a", "v1.tar.gz")})
		if refused := err != nil && strings.Contains(err.Error(), "of more than 4096 bytes"); refused != c.refused || !c.refused && err != nil {
			t.Errorf("%s: %.1000v", c.what, err)
		}
	}
}

// bombs are small files that would have a reader of ELF files allocate far more
// than they hold. want is the refusal; "" is for the one that asks for nothing,
// since the part that inflates is no longer read.
func bombs(t *testing.T) []struct {
	name, data, want string
} {
	t.Helper()
	phnum := []byte(loadable{}.String())
	binary.LittleEndian.PutUint16(phnum[56:], 0xffff)

	// 65535 needed libraries, that all have the same long name.
	needed := loadable{needed: []string{strings.Repeat("l", 1<<20)}, dyn: func(d []elf.Dyn64) []elf.Dyn64 {
		all := make([]elf.Dyn64, 0xffff, 0x10001)
		for i := range all {
			all[i] = d[0]
		}
		return append(all, d[1:]...)
	}}

	// Section names that inflate to 256 MiB.
	var z bytes.Buffer
	binary.Write(&z, binary.LittleEndian, elf.Chdr64{Type: uint32(elf.COMPRESS_ZLIB), Size: 256 << 20, Addralign: 1})
	zw := zlib.NewWriter(&z)
	zero := make([]byte, 1<<20)
	for range 256 {
		if _, err := zw.Write(zero); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	h := elf.Header64{
		Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64, Phentsize: 56,
		Shoff: 64, Shentsize: 64, Shnum: 2, Shstrndx: 1,
	}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA], h.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1
	var names bytes.Buffer
	binary.Write(&names, binary.LittleEndian, h)
	binary.Write(&names, binary.LittleEndian, []elf.Section64{{}, {
		Type: uint32(elf.SHT_STRTAB), Flags: uint64(elf.SHF_COMPRESSED), Off: 192, Size: uint64(z.Len()),
	}})
	names.Write(z.Bytes())

	return []struct{ name, data, want string }{
		{"program headers", string(phnum), "65535 program headers, more than 128"},
		{"needed libraries", needed.String(), "a dynamic segment of 1048592 bytes, more than 65536"},
		{"section names", names.String(), ""},
	}
}

// Reading a bomb allocates next to nothing. The bound is far above what the
// reader uses and far below what each file asks for.
func TestReadELFBoundsItsMemory(t *testing.T) {
	const most = 32 << 20
	for _, b := range bombs(t) {
		r := strings.NewReader(b.data)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := readOne(t, r)
		runtime.ReadMemStats(&after)
		if used := after.TotalAlloc - before.TotalAlloc; used > most {
			t.Errorf("%s: allocated %d bytes for a file of %d", b.name, used, len(b.data))
		}
		switch {
		case b.want == "" && err != nil:
			t.Errorf("%s: %v", b.name, err)
		case b.want != "" && (err == nil || !strings.Contains(err.Error(), b.want)):
			t.Errorf("%s: %v, want %q", b.name, err, b.want)
		}
	}
}

func FuzzReadELF(f *testing.F) {
	for _, l := range []loadable{
		{},
		{interp: loader, needed: []string{"libc.so.6", "libx.so"}},
		{needed: []string{"libx.so"}, noSections: true},
		{needed: []string{"libx.so"}, badLink: true},
		{needed: []string{"libx.so"}, progs: again(elf.PT_LOAD)},
		{typ: elf.ET_REL},
	} {
		f.Add([]byte(l.String()))
	}
	f.Add(big32("libx.so"))
	f.Fuzz(func(t *testing.T, data []byte) {
		n := newPackNeeds()
		if err := n.readELF("bin/a", bytes.NewReader(data)); err != nil {
			return
		}
		if n.names > maxNames {
			t.Errorf("kept %d bytes of names", n.names)
		}
		for l := range n.needLib {
			if len(l) > max(maxSoname, maxShebang) || strings.Contains(l[1:], "/") {
				t.Errorf("needs %q", l)
			}
		}
	})
}

func FuzzReadNeeds(f *testing.F) {
	archive := func(headers ...tar.Header) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, h := range headers {
			if err := tw.WriteHeader(&h); err != nil {
				f.Fatal(err)
			}
		}
		if err := tw.Flush(); err != nil {
			f.Fatal(err)
		}
		return buf.Bytes()
	}
	f.Add(archive(tar.Header{Name: "p/v1/", Typeflag: tar.TypeDir}, tar.Header{Name: "p/v1/lib/a", Linkname: "b", Typeflag: tar.TypeSymlink}))
	f.Add(archive(tar.Header{Name: "p/v1/lib/a", Linkname: "p/v1/lib/a", Typeflag: tar.TypeLink}))
	f.Add(archive(tar.Header{Name: "p/v1/lib/a", Typeflag: tar.TypeFifo}))
	f.Add(archive(tar.Header{Name: "../a", Typeflag: tar.TypeReg}))
	f.Fuzz(func(t *testing.T, data []byte) {
		file := filepath.Join(t.TempDir(), "v1.tar.gz")
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		n, err := readNeeds(PackFile{Project: "p", Version: "1", Path: file})
		if err != nil {
			return
		}
		_ = n.settle() // a refusal is as good an answer as any here
		for lib := range n.libs {
			if !n.own[lib] {
				t.Errorf("offers %q, which it does not have", lib)
			}
		}
		if len(n.programs) > len(n.files)+len(n.links) {
			t.Errorf("%d programs in %d entries", len(n.programs), len(n.files)+len(n.links))
		}
	})
}
