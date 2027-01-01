package seed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// packEntry is one entry of a test package, named relative to its root. A
// link's target goes in link; without one the entry is a regular file.
type packEntry struct {
	name string
	mode int64
	data string
	link string
	typ  byte // the tar type, when it is not the one the other fields call for
}

// writeTarPack writes the tarball a split would, with entries under
// <project>/v<version>/.
func writeTarPack(t *testing.T, dir, proj, ver string, entries ...packEntry) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	root := proj + "/v" + ver + "/"
	if err := tw.WriteHeader(&tar.Header{Name: root, Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		h := &tar.Header{Name: root + e.name, Mode: e.mode, Size: int64(len(e.data)), Typeflag: tar.TypeReg}
		if e.link != "" {
			h = &tar.Header{Name: root + e.name, Linkname: e.link, Mode: 0o777, Typeflag: tar.TypeSymlink}
		}
		if e.typ != 0 {
			h.Typeflag = e.typ
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writePack(t, dir, proj, ver, buf.String())
}

// loadable describes an ELF file by what the loader reads in it.
type loadable struct {
	typ        elf.Type // ET_DYN when zero
	interp     string
	needed     []string
	noSections bool // keep the dynamic segment, drop the section table
	cutInterp  bool // the loader's segment runs past the end of the file
	badLink    bool // the dynamic segment names a string table that is not loaded

	// dyn and progs, when set, have the last word on the dynamic table and on
	// the program headers.
	dyn   func([]elf.Dyn64) []elf.Dyn64
	progs func([]elf.Prog64) []elf.Prog64
}

// String lays the file out as header, contents, sections and program headers.
// A file with a loader or needed libraries is loaded whole, at the address that is
// the offset.
func (l loadable) String() string {
	const ehsize, phsize, shsize = 64, 56, 64
	le := binary.LittleEndian
	if l.typ == elf.ET_NONE {
		l.typ = elf.ET_DYN
	}
	var body bytes.Buffer
	at := func() uint64 { return uint64(ehsize + body.Len()) }
	var progs []elf.Prog64
	segment := func(typ elf.ProgType, off, size uint64) {
		progs = append(progs, elf.Prog64{Type: uint32(typ), Flags: 4, Off: off, Vaddr: off, Filesz: size, Memsz: size, Align: 1})
	}
	if l.interp != "" {
		size := uint64(len(l.interp) + 1)
		if l.cutInterp {
			size = maxShebang
		}
		segment(elf.PT_INTERP, at(), size)
		body.WriteString(l.interp + "\x00")
	}
	sections := []elf.Section64{{}}
	if len(l.needed) > 0 {
		strs, dyn := []byte{0}, []elf.Dyn64{}
		for _, n := range l.needed {
			dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_NEEDED), Val: uint64(len(strs))})
			strs = append(append(strs, n...), 0)
		}
		strtab := at()
		if l.badLink {
			strtab = 1 << 40
		}
		dyn = append(dyn, elf.Dyn64{Tag: int64(elf.DT_STRTAB), Val: strtab}, elf.Dyn64{Tag: int64(elf.DT_NULL)})
		if l.dyn != nil {
			dyn = l.dyn(dyn)
		}
		sections = append(sections, elf.Section64{Name: 1, Type: uint32(elf.SHT_STRTAB), Off: at(), Size: uint64(len(strs))})
		body.Write(strs)
		size := uint64(16 * len(dyn))
		segment(elf.PT_DYNAMIC, at(), size)
		sections = append(sections, elf.Section64{Name: 9, Type: uint32(elf.SHT_DYNAMIC), Off: at(), Size: size, Link: 1, Entsize: 16})
		binary.Write(&body, le, dyn)
	}
	names := "\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
	sections = append(sections, elf.Section64{Name: 18, Type: uint32(elf.SHT_STRTAB), Off: at(), Size: uint64(len(names))})
	body.WriteString(names)
	h := elf.Header64{
		Type: uint16(l.typ), Machine: uint16(elf.EM_X86_64), Version: 1,
		Ehsize: ehsize, Phentsize: phsize, Shentsize: shsize,
	}
	copy(h.Ident[:], elf.ELFMAG)
	h.Ident[elf.EI_CLASS], h.Ident[elf.EI_DATA], h.Ident[elf.EI_VERSION] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), 1
	if !l.noSections {
		h.Shoff, h.Shnum, h.Shstrndx = at(), uint16(len(sections)), uint16(len(sections)-1)
		binary.Write(&body, le, sections)
	}
	if len(l.needed) > 0 || l.interp != "" {
		segment(elf.PT_LOAD, 0, 0)
		all := progs
		if l.progs != nil {
			all = l.progs(slices.Clone(progs))
		}
		load := &progs[len(progs)-1]
		load.Filesz = at() + phsize*uint64(len(all))
		load.Memsz = load.Filesz
	}
	if l.progs != nil {
		progs = l.progs(progs)
	}
	h.Phoff, h.Phnum = at(), uint16(len(progs))
	var out bytes.Buffer
	binary.Write(&out, le, h)
	out.Write(body.Bytes())
	binary.Write(&out, le, progs)
	return out.String()
}

func measure(t *testing.T, dir string) (got map[string][]string, err error) {
	t.Helper()
	packs, err := ListPacks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return measurePacks(t, packs)
}

// measurePacks reports a crash as a failure: a package that cannot be read is
// an error, never a panic.
func measurePacks(t *testing.T, packs []PackFile) (got map[string][]string, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("MeasureRequires panicked: %v", r)
		}
	}()
	return MeasureRequires(packs)
}

// The error of a package that cannot be opened is the one of the open.
func TestMeasureRequiresOfAMissingFile(t *testing.T) {
	got, err := measurePacks(t, []PackFile{{Project: "ex.org/a", Version: "1", Path: filepath.Join(t.TempDir(), "v1.tar.gz")}})
	if !errors.Is(err, fs.ErrNotExist) || got != nil {
		t.Errorf("got %v, %v, want fs.ErrNotExist", got, err)
	}
}

const loader = "/lib64/ld-linux-x86-64.so.2"

func TestMeasureRequires(t *testing.T) {
	dir := t.TempDir()
	// libc: the loader is a link, as in glibc; it asks for nothing.
	writeTarPack(t, dir, "ex.org/libc", "1",
		packEntry{name: "lib/libc.so.6", mode: 0o755, data: loadable{interp: loader}.String()},
		packEntry{name: "lib/ld-2.so", mode: 0o755, data: loadable{}.String()},
		packEntry{name: "lib64/ld-linux-x86-64.so.2", link: "../lib/ld-2.so"})
	writeTarPack(t, dir, "ex.org/libz", "1",
		packEntry{name: "lib/libz.so.1.3", mode: 0o755, data: loadable{needed: []string{"libc.so.6"}}.String()},
		packEntry{name: "lib/libz.so.1", link: "libz.so.1.3"})
	// a program: its loader, a library through a link, and one of its own that
	// lies in a private directory.
	writeTarPack(t, dir, "ex.org/tool", "1",
		packEntry{name: "bin/tool", mode: 0o755, data: loadable{interp: loader, needed: []string{"libz.so.1", "libpriv.so"}}.String()},
		packEntry{name: "lib/tool/libpriv.so", mode: 0o644, data: loadable{}.String()})
	// only the loader is asked for.
	writeTarPack(t, dir, "ex.org/static-pie", "1",
		packEntry{name: "bin/s", mode: 0o755, data: loadable{interp: loader}.String()})
	// scripts: of another package, of itself, of the host, and one nobody runs.
	writeTarPack(t, dir, "ex.org/scripts", "1",
		packEntry{name: "bin/a", mode: 0o755, data: "#!/usr/bin/env tool\n"},
		packEntry{name: "bin/b", mode: 0o755, data: "#! /bin/sh -e\n"},
		packEntry{name: "bin/c", mode: 0o755, data: "#!/usr/bin/env a\n"},
		packEntry{name: "share/doc.sh", mode: 0o644, data: "#!/opt/none\n"})
	// an object file names libraries for nobody.
	writeTarPack(t, dir, "ex.org/objects", "1",
		packEntry{name: "lib/crt1.o", mode: 0o644, data: loadable{typ: elf.ET_REL, needed: []string{"libnone.so"}}.String()},
		packEntry{name: "share/empty", mode: 0o755})
	got, err := measure(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"ex.org/libc":       {},
		"ex.org/libz":       {"ex.org/libc"},
		"ex.org/tool":       {"ex.org/libc", "ex.org/libz"},
		"ex.org/static-pie": {"ex.org/libc"},
		"ex.org/scripts":    {"ex.org/tool"},
		"ex.org/objects":    {},
	}
	if !reflect.DeepEqual(got, want) { // tells [] from nil too
		t.Errorf("got  %#v\nwant %#v", got, want)
	}
}

// What ranByName declares is added to what is measured.
func TestMeasureRequiresAddsWhatIsRunByName(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "ex.org/libc", "1", packEntry{name: "lib/libc.so.6", mode: 0o755, data: loadable{}.String()})
	writeTarPack(t, dir, "gnu.org/bison", "3", packEntry{name: "bin/bison", mode: 0o755, data: loadable{needed: []string{"libc.so.6"}}.String()})
	if _, err := measure(t, dir); err == nil || !strings.Contains(err.Error(), "gnu.org/bison runs gnu.org/m4, which is not among the packages") {
		t.Errorf("without m4: %v", err)
	}
	writeTarPack(t, dir, "gnu.org/m4", "1", packEntry{name: "bin/m4", mode: 0o755, data: loadable{}.String()})
	got, err := measure(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ex.org/libc", "gnu.org/m4"}; !reflect.DeepEqual(got["gnu.org/bison"], want) {
		t.Errorf("bison requires %v, want %v", got["gnu.org/bison"], want)
	}
}

// Texinfo's scripts run awk and sed without a #! line that says so.
func TestMeasureRequiresOfTexinfo(t *testing.T) {
	dir := t.TempDir()
	want := []string{"gnu.org/gawk", "gnu.org/sed"}
	for _, project := range append([]string{"gnu.org/texinfo"}, want...) {
		writeTarPack(t, dir, project, "1")
	}
	if got, err := measure(t, dir); err != nil || !reflect.DeepEqual(got["gnu.org/texinfo"], want) {
		t.Errorf("texinfo requires %v, %v, want %v", got["gnu.org/texinfo"], err, want)
	}
}

func TestMeasureRequiresRefusals(t *testing.T) {
	lib := func(name string) packEntry {
		return packEntry{name: name, mode: 0o755, data: loadable{}.String()}
	}
	cases := map[string]struct {
		build func(t *testing.T, dir string)
		want  string
	}{
		"two versions": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1")
			writeTarPack(t, dir, "ex.org/a", "2")
		}, "ex.org/a is there in two versions"},
		"library of nobody": {func(t *testing.T, dir string) {
			// share is not where a loader looks.
			writeTarPack(t, dir, "ex.org/b", "1", lib("share/libx.so"))
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: loadable{needed: []string{"libx.so"}}.String()})
		}, `ex.org/a: bin/a needs the library libx.so, which no package holds`},
		"library of two": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/b", "1", lib("lib/libx.so"))
			writeTarPack(t, dir, "ex.org/c", "1", lib("lib64/libx.so"))
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: loadable{needed: []string{"libx.so"}}.String()})
		}, `needs the library libx.so, which ex.org/b, ex.org/c all hold`},
		"program of nobody": {func(t *testing.T, dir string) {
			// the package holds a file of that name, but not where PATH looks.
			writeTarPack(t, dir, "ex.org/a", "1",
				packEntry{name: "bin/a", mode: 0o755, data: "#!/usr/bin/env perl\n"},
				packEntry{name: "share/perl", mode: 0o644, data: "x"})
		}, `ex.org/a: bin/a needs the program perl, which no package holds`},
		"interpreter path": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: "#!/usr/bin/perl -w\n"})
		}, `bin/a: the interpreter line "#!/usr/bin/perl -w" is neither`},
		"env with a flag": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: "#!/usr/bin/env -S perl\n"})
		}, "is neither /bin/sh nor"},
		"env with a path": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: "#!/usr/bin/env ../perl\n"})
		}, "is neither /bin/sh nor"},
		"no interpreter": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: "#!\n"})
		}, "is neither /bin/sh nor"},
		"long interpreter": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: "#!/bin/sh " + strings.Repeat("x", maxShebang)})
		}, fmt.Sprintf("an interpreter line longer than %d bytes", maxShebang)},
		"loader name": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: loadable{interp: strings.Repeat("l", maxShebang)}.String()})
		}, fmt.Sprintf("a loader name of %d bytes", maxShebang+1)},
		"no section table": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: loadable{needed: []string{"libx.so"}, noSections: true}.String()})
		}, `bin/a needs the library libx.so, which no package holds`},
		"control character in a library name": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: loadable{needed: []string{"libx.so\nPACK ok"}}.String()})
		}, `ex.org/a 1: bin/a: the library name "libx.so\nPACK ok" has a control character`},
		"control character in the loader name": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: loadable{interp: "/lib/ld\x1b[2J.so"}.String()})
		}, `ex.org/a 1: bin/a: the library name "/lib/ld\x1b[2J.so" has a control character`},
		"broken ELF": {func(t *testing.T, dir string) {
			writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: "bin/a", mode: 0o755, data: elf.ELFMAG + "junk"})
		}, "ex.org/a 1: bin/a: an ELF header cut short: "},
		"not gzip": {func(t *testing.T, dir string) {
			writePack(t, dir, "ex.org/a", "1", "tarball")
		}, "ex.org/a 1: "},
		"not tar": {func(t *testing.T, dir string) {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			if _, err := zw.Write(bytes.Repeat([]byte("x"), 1024)); err != nil {
				t.Fatal(err)
			}
			if err := zw.Close(); err != nil {
				t.Fatal(err)
			}
			writePack(t, dir, "ex.org/a", "1", buf.String())
		}, "ex.org/a 1: " + tar.ErrHeader.Error()},
		"foreign entry": {func(t *testing.T, dir string) {
			// the tarball of b, filed as a's.
			writeTarPack(t, dir, "ex.org/b", "1", packEntry{name: "bin/b", mode: 0o644, data: "x"})
			from := filepath.Join(dir, "ex.org", "b")
			if err := os.Rename(from, filepath.Join(dir, "ex.org", "a")); err != nil {
				t.Fatal(err)
			}
		}, `the entry "ex.org/b/v1/bin/b" is not under ex.org/a/v1/`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c.build(t, dir)
			got, err := measure(t, dir)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
			if got != nil {
				t.Errorf("a result came with the error: %v", got)
			}
		})
	}
}

// A script counts where a package's programs are run from, not in a library or
// data directory, whatever its executable bit says.
func TestMeasureRequiresReadsScriptsWhereTheyAreRun(t *testing.T) {
	for name, want := range map[string][]string{
		"bin/s":                      {"ex.org/perl"},
		"sbin/s":                     {"ex.org/perl"},
		"libexec/a/s":                {"ex.org/perl"},
		"lib/python3/tests/data.py":  {},
		"share/doc/bin/example.perl": {},
	} {
		dir := t.TempDir()
		writeTarPack(t, dir, "ex.org/a", "1", packEntry{name: name, mode: 0o755, data: "#!/usr/bin/env perl\n"})
		writeTarPack(t, dir, "ex.org/perl", "5", packEntry{name: "bin/perl", mode: 0o755, data: "x"})
		got, err := measure(t, dir)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got["ex.org/a"], want) {
			t.Errorf("%s: requires %q, want %q", name, got["ex.org/a"], want)
		}
	}
}

// The limits themselves are accepted: an interpreter line that ends the file at
// maxShebang bytes, a loader name of as many.
func TestMeasureRequiresAtTheLimits(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("l", maxShebang-1) // and its NUL
	line := "#!/bin/sh "
	writeTarPack(t, dir, "ex.org/a", "1",
		packEntry{name: "bin/s", mode: 0o755, data: line + strings.Repeat("x", maxShebang-len(line))},
		packEntry{name: "bin/p", mode: 0o755, data: loadable{interp: "/lib/" + name[5:]}.String()},
		packEntry{name: "lib/" + name[5:], mode: 0o755, data: loadable{}.String()})
	if got, err := measure(t, dir); err != nil || len(got["ex.org/a"]) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}

// The size is judged on the header, before a byte goes to the disk.
func TestMeasureRequiresBoundsAnELFFile(t *testing.T) {
	n := newPackNeeds()
	data := loadable{}.String()
	if err := n.readFile("bin/a", &tar.Header{Size: maxProgram + 1}, strings.NewReader(data)); err == nil || !strings.Contains(err.Error(), "an ELF file of 1073741825 bytes, more than") {
		t.Errorf("over the limit: %v", err)
	}
	if err := n.readFile("bin/a", &tar.Header{Size: maxProgram}, strings.NewReader(data)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
}

// readOne reads one executable of a package, whose content is r.
func readOne(t *testing.T, r io.Reader) (err error) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Errorf("readFile panicked: %v", p)
		}
	}()
	n := newPackNeeds()
	return n.readFile("bin/a", &tar.Header{Size: 1, Mode: 0o755}, r)
}

// A read that fails is the error, whether it fails in the first bytes or in
// what follows a header that is already complete.
func TestMeasureRequiresReportsAFailedRead(t *testing.T) {
	broken := errors.New("broken stream")
	if err := readOne(t, iotest.ErrReader(broken)); !errors.Is(err, broken) {
		t.Errorf("in the first bytes: %v", err)
	}
	whole := loadable{}.String() + strings.Repeat("\x00", maxShebang)
	if err := readOne(t, io.MultiReader(strings.NewReader(whole), iotest.ErrReader(broken))); !errors.Is(err, broken) {
		t.Errorf("after a complete ELF file: %v", err)
	}
}

func TestMeasureRequiresNeedsATemporaryDirectory(t *testing.T) {
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))
	if err := readOne(t, strings.NewReader(loadable{}.String())); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a temporary directory: %v", err)
	}
}

func TestMeasureRequiresRefusesADamagedELFFile(t *testing.T) {
	if err := readOne(t, strings.NewReader(loadable{interp: "/l", cutInterp: true, noSections: true}.String())); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a loader name that runs past the end of the file: %v", err)
	}
	if err := readOne(t, strings.NewReader(loadable{needed: []string{"libc.so.6"}, badLink: true}.String())); err == nil || !strings.Contains(err.Error(), "the name of a needed library: the address 0x10000000001 is in no loaded segment") {
		t.Errorf("a string table that is not loaded: %v", err)
	}
}
