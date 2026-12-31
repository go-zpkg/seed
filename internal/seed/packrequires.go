package seed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// maxProgram bounds one ELF file of a package. The largest of gcc 15, cc1plus,
// is several times smaller.
const maxProgram = 1 << 30

// ranByName lists what a project runs, or has the compiler read, without any
// file saying so in a form MeasureRequires can read: bison starts m4 by name,
// gcc starts as and ld, the headers of glibc include those of the kernel. It
// adds to what is measured and never replaces it.
//
// A shell utility is listed only where the package's main program is itself a
// shell script (autoconf's output and libtool), not for a side script such as
// gzip's zgrep.
var ranByName = map[string][]string{
	"gnu.org/autoconf": {"gnu.org/coreutils", "gnu.org/grep", "gnu.org/m4", "gnu.org/sed"},
	"gnu.org/automake": {"gnu.org/autoconf"},
	"gnu.org/bison":    {"gnu.org/m4"},
	"gnu.org/gcc":      {"gnu.org/binutils", "gnu.org/gcc/libstdcxx", "gnu.org/glibc"},
	"gnu.org/glibc":    {"kernel.org/linux-headers"},
	"gnu.org/libtool":  {"gnu.org/coreutils", "gnu.org/grep", "gnu.org/sed"},
}

// packNeeds is what one tarball offers and asks for.
type packNeeds struct {
	own      map[string]bool   // basename of every file it holds
	libs     map[string]bool   // basenames in lib and lib64, which the loader finds
	programs map[string]bool   // basenames in bin and sbin, which PATH finds
	needLib  map[string]string // soname -> the file that asks for it
	needProg map[string]string // program -> the script that asks for it
}

// MeasureRequires says, for each project of packs, which other projects of packs
// it needs to run: the owner of every shared library and program interpreter its
// ELF files name, the owner of every interpreter its executable scripts name,
// and what ranByName declares.
//
// Whatever is asked for and owned by no package is an error, as is a library two
// packages offer: a consumer reads the result as the whole graph, so a guess or a
// gap here is a program that does not start there. /bin/sh and /usr/bin/env come
// from the host, as they do for relocateShebang.
func MeasureRequires(packs []PackFile) (map[string][]string, error) {
	needs := map[string]*packNeeds{}
	for _, p := range packs {
		if needs[p.Project] != nil {
			return nil, fmt.Errorf("%s is there in two versions: which one a library belongs to is not decidable", p.Project)
		}
		n, err := readNeeds(p)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", p.Project, p.Version, err)
		}
		needs[p.Project] = n
	}
	libs, programs := map[string][]string{}, map[string][]string{}
	for _, p := range packs { // in the order of packs: errors do not move
		for name := range needs[p.Project].libs {
			libs[name] = append(libs[name], p.Project)
		}
		for name := range needs[p.Project].programs {
			programs[name] = append(programs[name], p.Project)
		}
	}
	out := map[string][]string{}
	for _, p := range packs {
		n := needs[p.Project]
		req := map[string]bool{}
		for _, d := range ranByName[p.Project] {
			if needs[d] == nil {
				return nil, fmt.Errorf("%s runs %s, which is not among the packages", p.Project, d)
			}
			req[d] = true
		}
		if err := owners(req, p.Project, "library", n.needLib, n.own, libs); err != nil {
			return nil, err
		}
		if err := owners(req, p.Project, "program", n.needProg, n.programs, programs); err != nil {
			return nil, err
		}
		list := make([]string, 0, len(req)) // never nil: the lock writes []
		for d := range req {
			list = append(list, d)
		}
		sort.Strings(list)
		out[p.Project] = list
	}
	return out, nil
}

// owners adds to req the project that offers each name of need. A name the
// project holds itself is not a requirement.
func owners(req map[string]bool, project, kind string, need map[string]string, own map[string]bool, offered map[string][]string) error {
	names := make([]string, 0, len(need))
	for name := range need {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if own[name] {
			continue
		}
		switch by := offered[name]; len(by) {
		case 0:
			return fmt.Errorf("%s: %s needs the %s %s, which no package holds", project, need[name], kind, name)
		case 1:
			req[by[0]] = true
		default:
			return fmt.Errorf("%s: %s needs the %s %s, which %s all hold", project, need[name], kind, name, strings.Join(by, ", "))
		}
	}
	return nil
}

// readNeeds reads one tarball, whose entries are <project>/v<version>/<path>.
func readNeeds(p PackFile) (*packNeeds, error) {
	f, err := openPack(p.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	n := &packNeeds{
		own: map[string]bool{}, libs: map[string]bool{}, programs: map[string]bool{},
		needLib: map[string]string{}, needProg: map[string]string{},
	}
	root := p.Project + "/v" + p.Version + "/"
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeSymlink && h.Typeflag != tar.TypeLink {
			continue
		}
		rel, ok := strings.CutPrefix(path.Clean(h.Name), root)
		if !ok {
			return nil, fmt.Errorf("the entry %q is not under %s", h.Name, root)
		}
		base := path.Base(rel)
		n.own[base] = true
		switch path.Dir(rel) {
		case "lib", "lib64":
			n.libs[base] = true
		case "bin", "sbin":
			n.programs[base] = true
		}
		// A link has no content: archive/tar reads it as empty, so it asks for nothing.
		if err := n.readFile(rel, h, tr); err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
	}
}

// runDirs are the directories a package's scripts are run from. Elsewhere the
// executable bit says nothing: python.org ships library modules and test data
// that carry it, with a #! line naming a program (python) no package holds.
var runDirs = map[string]bool{"bin": true, "sbin": true, "libexec": true}

// top is the first element of a relative path.
func top(rel string) string {
	first, _, _ := strings.Cut(rel, "/")
	return first
}

// readFile records what one regular file asks for: an ELF file wherever it is,
// a script only where it is run from.
func (n *packNeeds) readFile(rel string, h *tar.Header, r io.Reader) error {
	head := make([]byte, maxShebang)
	k, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	head = head[:k]
	switch {
	case bytes.HasPrefix(head, []byte(elf.ELFMAG)):
		if h.Size > maxProgram {
			return fmt.Errorf("an ELF file of %d bytes, more than %d", h.Size, maxProgram)
		}
		return n.readELF(rel, io.MultiReader(bytes.NewReader(head), r))
	case h.Mode&0o111 != 0 && runDirs[top(rel)] && bytes.HasPrefix(head, []byte("#!")):
		program, err := interpreter(head, h.Size > int64(k))
		if err != nil {
			return err
		}
		if program != "" {
			n.needProg[program] = rel
		}
	}
	return nil
}

// interpreter is the program a #! line has looked up in PATH, or "" for /bin/sh.
// relocateShebang left no other form in a package.
func interpreter(head []byte, more bool) (string, error) {
	line, _, whole := bytes.Cut(head, []byte("\n"))
	if !whole && more {
		return "", fmt.Errorf("an interpreter line longer than %d bytes", maxShebang)
	}
	f := strings.Fields(string(line[2:]))
	switch {
	case len(f) > 0 && f[0] == "/bin/sh":
		return "", nil
	case len(f) == 2 && f[0] == "/usr/bin/env" && programRE.MatchString(f[1]):
		return f[1], nil
	}
	return "", fmt.Errorf("the interpreter line %q is neither /bin/sh nor /usr/bin/env <program>", line)
}

// readELF records the libraries and the loader an ELF program or shared library
// names. The file goes through the disk: debug/elf seeks, and cc1 is too large to
// hold in memory for that.
func (n *packNeeds) readELF(rel string, r io.Reader) error {
	tmp, err := os.CreateTemp("", "seed-elf-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := io.Copy(tmp, r); err != nil {
		return err
	}
	f, err := elf.NewFile(tmp)
	if err != nil {
		return err
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return nil // an object file is linked, not loaded
	}
	dynamic := false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_DYNAMIC:
			dynamic = true
		case elf.PT_INTERP:
			if p.Filesz > maxShebang {
				return fmt.Errorf("a loader name of %d bytes", p.Filesz)
			}
			// ReadFull, not ReadAll: a segment that runs past the end of the
			// file would give ReadAll a shorter name and no error.
			b := make([]byte, p.Filesz)
			_, err := io.ReadFull(p.Open(), b)
			if err != nil {
				return err
			}
			n.needLib[path.Base(strings.TrimRight(string(b), "\x00"))] = rel
		}
	}
	// debug/elf finds the dynamic table by its section; the loader by its
	// segment. Without the section it would answer "no library" for a program
	// that has some.
	if dynamic && f.SectionByType(elf.SHT_DYNAMIC) == nil {
		return errors.New("a dynamic segment without its section: the libraries it needs cannot be read")
	}
	libs, err := f.ImportedLibraries()
	if err != nil {
		return err
	}
	for _, l := range libs {
		n.needLib[path.Base(l)] = rel
	}
	return nil
}
