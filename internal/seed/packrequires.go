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
	"maps"
	"math"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode"
)

// maxProgram bounds one ELF file of a package. The largest of gcc 15, cc1plus,
// is several times smaller.
const maxProgram = 1 << 30

// Bounds on what one package can make MeasureRequires hold in memory. Real
// programs have some ten segments, a dynamic segment of under a kilobyte and
// sonames of a few dozen bytes.
const (
	maxSegments = 128
	maxDynamic  = 64 << 10
	maxSoname   = 255
	maxLinks    = 40       // the kernel's own limit on links followed
	maxPath     = 4096     // and on the length of a path
	maxNames    = 16 << 20 // see spend
	maxWalked   = 1 << 30  // see follow
)

// ranByName lists what a project runs, or has the compiler read, without any
// file saying so in a form MeasureRequires can read: bison starts m4 by name,
// gcc starts as and ld, the headers of glibc include those of the kernel. It
// adds to what is measured and never replaces it.
//
// A shell utility is listed only where the package's main program is itself a
// shell script (autoconf's output, libtool and texindex), not for a side script
// such as gzip's zgrep. The compiler and the linker that libtool drives are the
// caller's choice, so they are not listed: listing them would put this gcc in the
// way of the one the caller means.
var ranByName = map[string][]string{
	"gnu.org/autoconf": {"gnu.org/coreutils", "gnu.org/gawk", "gnu.org/grep", "gnu.org/m4", "gnu.org/sed"},
	"gnu.org/automake": {"gnu.org/autoconf"},
	"gnu.org/bison":    {"gnu.org/m4"},
	"gnu.org/gcc":      {"gnu.org/binutils", "gnu.org/gcc/libstdcxx", "gnu.org/glibc"},
	"gnu.org/glibc":    {"kernel.org/linux-headers"},
	"gnu.org/libtool":  {"gnu.org/coreutils", "gnu.org/grep", "gnu.org/sed"},
	"gnu.org/texinfo":  {"gnu.org/gawk", "gnu.org/sed"},
}

// packNeeds is what one tarball offers and asks for.
type packNeeds struct {
	own      map[string]bool   // basenames of the shared libraries anywhere below lib and lib64
	libs     map[string]bool   // those directly in lib and lib64, which the loader finds
	programs map[string]bool   // basenames in bin and sbin, which PATH finds
	needLib  map[string]string // soname -> the file that asks for it
	needProg map[string]string // program -> the script that asks for it

	files map[string]bool   // every regular file -> it is a shared library
	links map[string]string // every symbolic link -> its target, as written
	dirs  map[string]bool   // every directory
	names int               // see spend

	leads   map[string]string // every path followed so far -> where it leads
	walked  int               // see walk
	walkErr error             // what stopped walk, see follow

	scripts map[string]script // the executable scripts outside runDirs
}

func newPackNeeds() *packNeeds {
	return &packNeeds{
		own: map[string]bool{}, libs: map[string]bool{}, programs: map[string]bool{},
		needLib: map[string]string{}, needProg: map[string]string{},
		files: map[string]bool{}, links: map[string]string{}, scripts: map[string]script{},
		dirs: map[string]bool{}, leads: map[string]string{},
	}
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
		if err := errors.Join(n.checkDirs(), n.settle()); err != nil {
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
// What the package offers is known once offer is called on the result.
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
	n := newPackNeeds()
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
		// Before the refusals below, which show the name whole.
		if len(h.Name) > maxPath || len(h.Linkname) > maxPath {
			return nil, fmt.Errorf("the entry %.64q… has a name or a target of more than %d bytes", h.Name, maxPath)
		}
		switch h.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeSymlink, tar.TypeLink:
		default:
			return nil, fmt.Errorf("the entry %q is of type %q: a package holds files, directories and links", h.Name, h.Typeflag)
		}
		if climbs(h.Name) || h.Typeflag == tar.TypeLink && climbs(h.Linkname) {
			return nil, fmt.Errorf("the entry %q has a \"..\" in its name or in its hard link target %q", h.Name, h.Linkname)
		}
		rel, ok := strings.CutPrefix(path.Clean(h.Name), root)
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeSymlink && h.Typeflag != tar.TypeLink {
			if ok { // else it is root, or a directory above it
				if err := n.addDirs(rel); err != nil {
					return nil, err
				}
			}
			continue
		}
		if !ok {
			return nil, fmt.Errorf("the entry %q is not under %s", h.Name, root)
		}
		if strings.ContainsFunc(rel, unicode.IsControl) {
			return nil, fmt.Errorf("the entry %q has a control character in its name", h.Name)
		}
		if err := n.record(root, rel, h); err != nil {
			return nil, err
		}
		// A link has no content: archive/tar reads it as empty, so it asks for nothing.
		if err := n.readFile(rel, h, tr); err != nil {
			return nil, fmt.Errorf("%s: %w", rel, err)
		}
	}
}

// climbs reports whether name has a ".." in it. path.Clean drops "s/.." as text,
// while the kernel, if s is a symbolic link, goes above the directory s leads to:
// the two then name different files.
func climbs(name string) bool {
	return strings.Contains("/"+name+"/", "/../")
}

// record notes that the package holds rel, and where it leads if it is a link.
func (n *packNeeds) record(root, rel string, h *tar.Header) error {
	_, file := n.files[rel]
	_, link := n.links[rel]
	if file || link {
		return fmt.Errorf("the entry %q is there twice", h.Name)
	}
	if len(h.Name) > maxPath || len(h.Linkname) > maxPath {
		return fmt.Errorf("the entry %.64q… has a name or a target of more than %d bytes", h.Name, maxPath)
	}
	if err := n.spend(h.Name + h.Linkname); err != nil {
		return err
	}
	if err := n.addDirs(path.Dir(rel)); err != nil {
		return err
	}
	switch h.Typeflag {
	case tar.TypeReg:
		n.files[rel] = false // readELF says otherwise for a shared library
	case tar.TypeSymlink:
		n.links[rel] = h.Linkname
	case tar.TypeLink:
		return n.hardLink(root, rel, h.Linkname)
	}
	return nil
}

// addDirs notes that the package holds the directory dir and those above it.
func (n *packNeeds) addDirs(dir string) error {
	for ; dir != "." && !n.dirs[dir]; dir = path.Dir(dir) {
		if err := n.spend(dir); err != nil {
			return err
		}
		n.dirs[dir] = true
	}
	return nil
}

// hardLink makes rel one more name for what target, named as the archive does,
// already is. It is not a link to follow: the kernel sees the same file under two
// names, and counts none of them against maxLinks.
func (n *packNeeds) hardLink(root, rel, target string) error {
	was, inside := strings.CutPrefix(path.Clean(target), root)
	if !inside {
		return fmt.Errorf("the hard link %q is to %q, which is not under %s", rel, target, root)
	}
	if to, ok := n.links[was]; ok {
		n.links[rel] = to // read from the directory of rel, as the kernel does
		return nil
	}
	shared, ok := n.files[was]
	if !ok {
		return fmt.Errorf("the hard link %q is to %q, which no entry before it is", rel, target)
	}
	n.files[rel] = shared
	s, ok := n.scripts[was]
	if !ok {
		return nil // no script, or one that counts already: it is in runDirs
	}
	if runDirs[top(rel)] {
		return n.runs(rel, s)
	}
	n.scripts[rel] = s
	return nil
}

// checkDirs refuses an entry placed below a link, which is written wherever the
// link leads and not where its name says, and one placed below a file: whichever
// of the two comes first, the other cannot be written unless it replaces it.
func (n *packNeeds) checkDirs() error {
	for _, rel := range slices.Sorted(maps.Keys(n.links)) {
		if n.dirs[rel] {
			return fmt.Errorf("%s is both a link and a directory", rel)
		}
	}
	for _, rel := range slices.Sorted(maps.Keys(n.files)) {
		if n.dirs[rel] {
			return fmt.Errorf("%s is both a file and a directory", rel)
		}
	}
	return nil
}

// spend counts what is kept in memory for one name, and refuses past maxNames.
func (n *packNeeds) spend(name string) error {
	n.names += len(name) + 64 // and the map entry it goes in
	if n.names > maxNames {
		return fmt.Errorf("more than %d bytes of names", maxNames)
	}
	return nil
}

// offer works out, once every entry is known, where each link leads, and fills
// own, libs and programs. Only a shared library counts as a library: a text file
// or a dangling link that has the name of one does not satisfy the loader, and
// must not hide that it is missing.
func (n *packNeeds) offer() error {
	add := func(rel string) {
		shared, ok := n.resolve(rel)
		if !ok {
			return
		}
		dir, base := path.Dir(rel), path.Base(rel)
		if shared && (top(rel) == "lib" || top(rel) == "lib64") {
			n.own[base] = true
			if dir == "lib" || dir == "lib64" {
				n.libs[base] = true
			}
		}
		if dir == "bin" || dir == "sbin" {
			n.programs[base] = true
		}
	}
	for rel := range n.files {
		add(rel)
	}
	for rel := range n.links {
		add(rel)
		if err := n.walkErr; err != nil {
			return err
		}
	}
	return nil
}

// resolve says whether the file that rel leads to is a shared library. ok is
// false when there is no file at the end.
func (n *packNeeds) resolve(rel string) (shared, ok bool) {
	if shared, ok := n.files[n.follow(rel)]; ok {
		return shared, true
	}
	return false, false
}

// settle works out, once every entry is known, what depends on where the links
// lead: what the package offers, then what its linked scripts ask for.
func (n *packNeeds) settle() error {
	if err := n.offer(); err != nil {
		return err
	}
	return n.linkedScripts()
}

// follow is the path that rel leads to through the links of the package, or "" when
// it leads out of the package or nowhere. What is at that path, if anything, is
// for the caller to look up. A path is walked once and the answer kept, so it
// counts as a name: many short links can lead to one long path. When that is too
// much work or too many names, n.walkErr says so and the answer means nothing.
func (n *packNeeds) follow(rel string) string {
	if _, ok := n.files[rel]; ok {
		return rel
	}
	if _, ok := n.leads[rel]; !ok {
		at, err := n.walk(rel)
		n.leads[rel], n.walkErr = at, errors.Join(n.walkErr, err, n.spend(rel+at))
	}
	return n.leads[rel]
}

// walk finds the path for follow, one path element at a time, as the kernel
// does: a link can stand for a directory in the middle of a path, and ".." after
// it is then the parent of the directory it leads to, which no rewriting of the
// path as text can tell.
func (n *packNeeds) walk(rel string) (string, error) {
	at, rest, hops := ".", rel, 0
	for rest != "" {
		var first string
		var more bool
		n.walked += len(at) + len(rest)
		if n.walked > maxWalked {
			return "", fmt.Errorf("the links take more than %d bytes of paths to follow", maxWalked)
		}
		first, rest, more = strings.Cut(rest, "/")
		switch first {
		case "", ".":
			continue
		case "..":
			if at == "." {
				return "", nil // out of the package
			}
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, first)
		if target, ok := n.links[next]; ok {
			hops++
			if hops > maxLinks || target == "" || path.IsAbs(target) {
				return "", nil
			}
			if more {
				target += "/" + rest
			}
			rest = target
			continue
		}
		if more && !n.dirs[next] {
			return "", nil
		}
		at = next
	}
	return at, nil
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
	case h.Mode&0o111 != 0 && bytes.HasPrefix(head, []byte("#!")):
		// Not run from here, unless a link says so: see linkedScripts.
		program, err := interpreter(head, h.Size > int64(k))
		n.scripts[rel] = script{program, err}
		if err != nil {
			return n.spend(err.Error())
		}
		return n.spend(program)
	}
	return nil
}

// script is what interpreter says of an executable script outside runDirs.
type script struct {
	program string
	err     error
}

// linkedScripts records what the scripts outside runDirs ask for when a link in
// one of runDirs leads to them. Such a link must lead to a file of the package:
// through a directory, or by a way out of the package, it could make scripts
// runnable that nothing here has looked at.
func (n *packNeeds) linkedScripts() error {
	for _, rel := range slices.Sorted(maps.Keys(n.links)) { // errors do not move
		if !runDirs[top(rel)] {
			continue
		}
		file := n.follow(rel)
		if err := n.walkErr; err != nil {
			return err
		}
		if _, ok := n.files[file]; !ok {
			return fmt.Errorf("the link %s -> %q leads to no file of the package", rel, n.links[rel])
		}
		if s, ok := n.scripts[file]; ok {
			if err := n.runs(rel, s); err != nil {
				return err
			}
		}
	}
	return nil
}

// runs records that the script s is run as rel.
func (n *packNeeds) runs(rel string, s script) error {
	if s.err != nil {
		return fmt.Errorf("%s: %w", rel, s.err)
	}
	if s.program != "" {
		n.needProg[s.program] = rel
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
	phoff, phsize, err := programHeadersOnly(tmp)
	if err != nil {
		return err
	}
	f, err := elf.NewFile(tmp)
	if err != nil {
		return err
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return nil // an object file is linked, not loaded
	}
	n.files[rel] = f.Type == elf.ET_DYN
	hasLoader := false
	for _, p := range f.Progs {
		switch p.Type {
		case elf.PT_INTERP:
			hasLoader = true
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
			if err := n.library(rel, strings.TrimRight(string(b), "\x00")); err != nil {
				return err
			}
		}
	}
	libs, err := neededLibraries(f)
	if err != nil {
		return err
	}
	if hasLoader {
		if err := headersInMemory(f, phoff, phsize); err != nil {
			return fmt.Errorf("the program headers: %w", err)
		}
	}
	for _, l := range libs {
		if err := n.library(rel, l); err != nil {
			return err
		}
	}
	return nil
}

// headersInMemory refuses a program whose loader would not find in memory the
// size bytes of program headers that the file has at phoff.
//
// The kernel reads the headers from the file, and gives the loader their address
// in the memory of the program. The loader reads them again there, and finds the
// dynamic segment through what it reads (Linux fs/binfmt_elf.c, AT_PHDR; glibc
// elf/rtld.c). A library is not concerned: the loader reads its headers from the
// file (glibc elf/dl-load.c). Nor is a program that names no loader: none runs.
func headersInMemory(f *elf.File, phoff, size uint64) error {
	var first *elf.Prog
	held := false
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD {
			continue
		}
		if first == nil {
			first = p
		}
		if phoff < p.Off || phoff-p.Off >= p.Filesz {
			continue
		}
		held = true
		// Some kernels count the address from the first loaded segment, others from
		// the one that holds the headers.
		if p.Vaddr-p.Off != first.Vaddr-first.Off {
			return errors.New("their address depends on the kernel")
		}
	}
	if !held {
		return errors.New("no loaded segment holds them")
	}
	addr := first.Vaddr - first.Off + phoff
	for _, p := range f.Progs {
		// The loader takes the difference for the address the program is moved by.
		if p.Type == elf.PT_PHDR && p.Vaddr != addr {
			return fmt.Errorf("they are at %#x and say %#x", addr, p.Vaddr)
		}
	}
	b, err := mapped(f, addr, size)
	if err != nil {
		return err
	}
	if uint64(len(b)) != size {
		return errors.New("the loaded segment ends before they do")
	}
	return nil
}

// library records that rel is loaded with the library or loader name. The name
// goes as it is into messages, so one with a control character is refused, as it
// is for an entry.
func (n *packNeeds) library(rel, name string) error {
	if strings.ContainsFunc(name, unicode.IsControl) {
		return fmt.Errorf("the library name %q has a control character", name)
	}
	if err := n.spend(name); err != nil {
		return err
	}
	n.needLib[path.Base(name)] = rel
	return nil
}

// programHeadersOnly makes the ELF header in tmp say that the file has no
// sections, and refuses more than maxSegments program headers.
//
// A program is loaded from its segments; its sections are for tools. debug/elf
// reads the section names whatever it is asked for, and inflates them when they
// are marked compressed: a small file could have it allocate gigabytes. Reading
// what the loader reads is also the only way to report what the loader will do.
//
// It returns the offset in the file and the size of the program headers.
func programHeadersOnly(tmp *os.File) (phoff, size uint64, err error) {
	h := make([]byte, 64)
	if _, err := tmp.ReadAt(h, 0); err != nil {
		return 0, 0, fmt.Errorf("an ELF header cut short: %w", err)
	}
	var order binary.ByteOrder = binary.LittleEndian
	if elf.Data(h[elf.EI_DATA]) == elf.ELFDATA2MSB {
		order = binary.BigEndian
	}
	// Offsets of e_shoff and its end, of e_phnum, e_shnum and e_shstrndx.
	shoff, shoffEnd, phnum, shnum, shstrndx := 40, 48, 56, 60, 62
	phoff = order.Uint64(h[32:])
	if elf.Class(h[elf.EI_CLASS]) == elf.ELFCLASS32 {
		shoff, shoffEnd, phnum, shnum, shstrndx = 32, 36, 44, 48, 50
		phoff = uint64(order.Uint32(h[28:]))
	}
	if k := order.Uint16(h[phnum:]); k > maxSegments {
		return 0, 0, fmt.Errorf("%d program headers, more than %d", k, maxSegments)
	}
	// e_phentsize is just before e_phnum.
	size = uint64(order.Uint16(h[phnum:])) * uint64(order.Uint16(h[phnum-2:]))
	clear(h[shoff:shoffEnd])
	clear(h[shnum : shnum+2])
	clear(h[shstrndx : shstrndx+2])
	_, err = tmp.WriteAt(h, 0)
	return phoff, size, err
}

// neededLibraries lists the DT_NEEDED names of f as the loader finds them: from
// the dynamic segment, through the addresses the file is mapped at. A file with
// no dynamic segment needs none.
func neededLibraries(f *elf.File) ([]string, error) {
	var dyn *elf.Prog
	for _, p := range f.Progs {
		if p.Type != elf.PT_DYNAMIC {
			continue
		}
		if dyn != nil {
			return nil, errors.New("two dynamic segments")
		}
		dyn = p
	}
	if dyn == nil {
		return nil, nil
	}
	if dyn.Filesz > maxDynamic {
		return nil, fmt.Errorf("a dynamic segment of %d bytes, more than %d", dyn.Filesz, maxDynamic)
	}
	table, err := mapped(f, dyn.Vaddr, dyn.Filesz)
	if err != nil {
		return nil, fmt.Errorf("the dynamic segment: %w", err)
	}
	word := 8
	if f.Class == elf.ELFCLASS32 {
		word = 4
	}
	value := func(b []byte) uint64 {
		if word == 4 {
			return uint64(f.ByteOrder.Uint32(b))
		}
		return f.ByteOrder.Uint64(b)
	}
	var names []uint64
	var strtab uint64
	ended, hasStrtab := false, false
	for ; len(table) >= 2*word && !ended; table = table[2*word:] {
		v := value(table[word:])
		switch elf.DynTag(value(table)) {
		case elf.DT_NULL:
			ended = true
		case elf.DT_NEEDED:
			names = append(names, v)
		case elf.DT_STRTAB:
			strtab, hasStrtab = v, true // the loader keeps the last one too
		case elf.DT_FILTER, elf.DT_AUXILIARY, elf.DT_AUDIT, elf.DT_DEPAUDIT:
			// Each names a library the loader opens as well. No package has one, so
			// they are refused, not read.
			return nil, fmt.Errorf("a dynamic segment with the entry %v, which is not supported", elf.DynTag(value(table)))
		}
	}
	if !ended {
		return nil, errors.New("a dynamic segment without its end mark")
	}
	if len(names) > 0 && !hasStrtab {
		return nil, errors.New("a dynamic segment that needs libraries and has no string table")
	}
	libs := make([]string, 0, len(names))
	for _, off := range names {
		b, err := mapped(f, strtab+off, maxSoname+1)
		if err != nil {
			return nil, fmt.Errorf("the name of a needed library: %w", err)
		}
		name, _, whole := bytes.Cut(b, []byte{0})
		if !whole {
			return nil, fmt.Errorf("the name of a needed library has no end within %d bytes", len(b))
		}
		libs = append(libs, string(name))
	}
	return libs, nil
}

// mapped reads the bytes of f that are loaded at addr, at most `most` of them:
// fewer when the segment ends first. An address in no loaded segment, or in two,
// is refused: what the program would read there is not decided by the file.
func mapped(f *elf.File, addr, most uint64) ([]byte, error) {
	var seg *elf.Prog
	for _, p := range f.Progs { // the segment whose bytes are at addr
		if p.Type != elf.PT_LOAD || addr < p.Vaddr || addr-p.Vaddr >= p.Filesz {
			continue
		}
		if seg != nil {
			return nil, fmt.Errorf("the address %#x is in two loaded segments", addr)
		}
		seg = p
	}
	if seg == nil {
		return nil, fmt.Errorf("the address %#x is in no loaded segment", addr)
	}
	page := largestPage(f.Machine)
	sharePage := func(p, q *elf.Prog) bool { return overlap(p, q, page) }
	for _, p := range f.Progs {
		if p != seg && p.Type == elf.PT_LOAD && sharePage(p, seg) {
			return nil, fmt.Errorf("the address %#x is in a loaded segment that shares a page with another", addr)
		}
	}
	b := make([]byte, min(most, seg.Filesz-(addr-seg.Vaddr)))
	if _, err := seg.ReadAt(b, int64(addr-seg.Vaddr)); err != nil {
		return nil, err
	}
	return b, nil
}

// largestPage is the largest page a kernel for the machine may have: x86 has one
// size, and the others go up to 64 KiB. Two segments can be apart with small
// pages and share a large one.
func largestPage(m elf.Machine) uint64 {
	if m == elf.EM_X86_64 || m == elf.EM_386 {
		return 4 << 10
	}
	return 64 << 10
}

// overlap says whether two segments take up a common page of the given size.
// The kernel maps whole pages, and the segment mapped last hides what the other
// had there, even at addresses that neither of the two program headers covers. A
// linker told not to align segments (ld -n, ld -N) writes such files; they are
// refused with the others.
func overlap(p, q *elf.Prog, page uint64) bool {
	pFirst, pLast, pAny := pages(p, page)
	qFirst, qLast, qAny := pages(q, page)
	return pAny && qAny && pFirst <= qLast && qFirst <= pLast
}

// pages is the first and the last page of p in memory; ok is false when it has
// none. A segment that runs past the end of the address space counts as being
// everywhere.
func pages(p *elf.Prog, page uint64) (first, last uint64, ok bool) {
	size := max(p.Memsz, p.Filesz)
	if size == 0 {
		return 0, 0, false
	}
	end := p.Vaddr + size - 1
	if end < p.Vaddr {
		return 0, math.MaxUint64, true
	}
	return p.Vaddr / page, end / page, true
}
