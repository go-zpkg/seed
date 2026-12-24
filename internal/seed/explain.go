package seed

import (
	"archive/tar"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"debug/dwarf"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// The seed2 vs seed3 question: seed2 is built by seed1's toolchain from the
// same sources as seed3 is built by seed2's, in the same /rebuild tree. The two
// trees differ in 393 files, and the cause found by hand was a path: seed2's gcc
// links seed1's static glibc objects, which record /seed1/src/... as their
// compilation directory. ExplainDiff turns "found by hand for one file" into a
// check of every differing file: a difference is accepted only when everything
// the file holds is equal once the old prefix is mapped to the new one, and the
// old prefix was really there. Anything else is named, never absorbed.

// Classes of an explained difference.
const (
	// ClassELFDebugPaths: an ELF file whose every section, segment and debug
	// entry is equal once the old prefix is mapped to the new one, and whose
	// debug information embedded the old prefix. The bytes differ only through
	// the string pools, the offsets that point into them, the layout those
	// shifts cause, and the build-id, which is checked against the file.
	ClassELFDebugPaths = "elf-debug-paths"
	// ClassTextPathArgs: a text file equal once the arguments that embed the old
	// prefix (a -L/seed1/... of a libtool archive) are dropped.
	ClassTextPathArgs = "text-path-args"
)

// ExplainOpts says which prefix is the leak: OldPrefix in the first tree is
// where the second tree has NewPrefix.
type ExplainOpts struct {
	OldPrefix string
	NewPrefix string
}

// Unexplained is one path whose difference no class accounts for.
type Unexplained struct {
	Path   string
	Reason string
}

// Explanation is the verdict of ExplainDiff.
type Explanation struct {
	Differing   int            // paths that differ in any field
	Classes     map[string]int // explained paths per class
	Unexplained []Unexplained  // sorted by path
}

// Bounds on what one file can make the classifier decode. Variables so a test can
// lower them.
var (
	maxExplainDIEs = 1 << 28
	maxExplainRows = 1 << 29
)

// ExplainDiff classifies every difference between two tar streams whose
// listings are la and lb. openA and openB return a fresh stream of each tar.
func ExplainDiff(la, lb *Listing, openA, openB func() (io.ReadCloser, error), o ExplainOpts) (*Explanation, error) {
	if o.OldPrefix == "" || o.OldPrefix == o.NewPrefix {
		return nil, errors.New("explain: the old prefix must be non-empty and differ from the new one")
	}
	ex := &Explanation{Classes: map[string]int{}}
	cands := map[string]bool{}
	for _, d := range Compare(la, lb) {
		ex.Differing++
		x, okA := la.Entries[d.Path]
		y, okB := lb.Entries[d.Path]
		if okA && okB && x.Type == "file" && y.Type == "file" && x.Link == y.Link &&
			x.UID == y.UID && x.GID == y.GID && x.MTime == y.MTime && x.Mode == y.Mode {
			cands[d.Path] = true
			continue
		}
		ex.Unexplained = append(ex.Unexplained, Unexplained{d.Path, d.Detail})
	}
	fa, err := fingerprintTar(openA, cands, o)
	if err != nil {
		return nil, err
	}
	fb, err := fingerprintTar(openB, cands, o)
	if err != nil {
		return nil, err
	}
	for p := range cands {
		class, why := classify(fa[p], fb[p])
		if why != "" {
			ex.Unexplained = append(ex.Unexplained, Unexplained{p, why})
			continue
		}
		ex.Classes[class]++
	}
	sort.Slice(ex.Unexplained, func(i, j int) bool { return ex.Unexplained[i].Path < ex.Unexplained[j].Path })
	return ex, nil
}

// fprint is what a file holds, reduced to parts that must agree, plus the number
// of times the old prefix was seen in the strings that were mapped.
type fprint struct {
	kind  string // "elf", "text" or "binary"
	parts map[string]string
	hits  int
	err   error
}

func (f *fprint) add(k, v string) { f.parts[k] = v }

func fingerprintTar(open func() (io.ReadCloser, error), want map[string]bool, o ExplainOpts) (map[string]*fprint, error) {
	rc, err := open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	tr := tar.NewReader(rc)
	out := map[string]*fprint{}
	for {
		hd, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar: %w", err)
		}
		p := strings.TrimSuffix(hd.Name, "/")
		if hd.Typeflag != tar.TypeReg || !want[p] {
			continue
		}
		if hd.Size > maxTreeEntry {
			return nil, fmt.Errorf("tar %s: %d bytes exceeds the %d byte entry limit", hd.Name, hd.Size, maxTreeEntry)
		}
		data := make([]byte, hd.Size)
		if _, err := io.ReadFull(tr, data); err != nil {
			return nil, fmt.Errorf("tar %s: %w", hd.Name, err)
		}
		out[p] = fingerprintFile(data, o)
	}
	// Read to the end so a published stream's digest is checked.
	if _, err := io.Copy(io.Discard, rc); err != nil {
		return nil, err
	}
	return out, nil
}

func fingerprintFile(data []byte, o ExplainOpts) *fprint {
	if bytes.HasPrefix(data, []byte("\x7fELF")) {
		return fingerprintELF(data, o)
	}
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	fp := &fprint{kind: "binary", parts: map[string]string{}}
	if bytes.IndexByte(head, 0) < 0 {
		fp.kind = "text"
		fingerprintText(fp, data, o)
	}
	return fp
}

// fingerprintText drops, from each line, the space-separated arguments that embed
// the old prefix (with their separator, keeping a closing quote they carried).
func fingerprintText(fp *fprint, data []byte, o ExplainOpts) {
	var b strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		toks := strings.Split(line, " ")
		kept := toks[:0:0]
		for _, t := range toks {
			if !strings.Contains(t, o.OldPrefix) {
				kept = append(kept, t)
				continue
			}
			fp.hits++
			if q := t[len(strings.TrimRight(t, `'"`)):]; q != "" && len(kept) > 0 {
				kept[len(kept)-1] += q
			}
		}
		b.WriteString(strings.Join(kept, " "))
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	fp.add("text", hex.EncodeToString(sum[:]))
}

func fingerprintELF(data []byte, o ExplainOpts) *fprint {
	fp := &fprint{kind: "elf", parts: map[string]string{}}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		fp.err = err
		return fp
	}
	defer f.Close()
	fp.add("header", fmt.Sprint(f.Class, f.Data, f.Version, f.OSABI, f.ABIVersion, f.Type, f.Machine, f.Entry))
	var ph strings.Builder
	for _, p := range f.Progs {
		fmt.Fprintln(&ph, p.Type, p.Flags, p.Off, p.Vaddr, p.Paddr, p.Filesz, p.Memsz, p.Align)
	}
	fp.add("segments", ph.String())

	var tbl strings.Builder
	for i, s := range f.Sections {
		pooled := false
		switch s.Name {
		case ".debug_info", ".debug_line", ".debug_str", ".debug_line_str":
			pooled = true // compared as decoded entries, or through the entries that use them
		}
		size := fmt.Sprint(s.Size)
		if pooled {
			size = "-"
		}
		off := "-"
		if s.Flags&elf.SHF_ALLOC != 0 {
			off = fmt.Sprint(s.Offset)
		}
		fmt.Fprintln(&tbl, i, s.Name, s.Type, uint64(s.Flags), s.Addr, size, s.Link, s.Info, s.Addralign, s.Entsize, off)
		if pooled || s.Type == elf.SHT_NOBITS || s.Type == elf.SHT_NULL {
			continue
		}
		if s.Name == ".note.gnu.build-id" {
			fp.add("build-id", buildIDPart(f, s, data))
			continue
		}
		b, err := s.Data()
		if err != nil {
			fp.err = fmt.Errorf("section %s: %w", s.Name, err)
			return fp
		}
		sum := sha256.Sum256(b)
		fp.add(fmt.Sprintf("section %d %s", i, s.Name), hex.EncodeToString(sum[:]))
	}
	fp.add("section table", tbl.String())

	if f.Section(".debug_info") != nil {
		m := func(s string) string {
			if n := strings.Count(s, o.OldPrefix); n > 0 {
				fp.hits += n
				s = strings.ReplaceAll(s, o.OldPrefix, o.NewPrefix)
			}
			return s
		}
		info, line, err := dwarfParts(f, m)
		if err != nil {
			fp.err = fmt.Errorf("dwarf: %w", err)
			return fp
		}
		fp.add("debug entries", info)
		fp.add("debug line tables", line)
	}
	return fp
}

// buildIDPart accepts a build-id only when it is the sha1 of the file with the
// id itself zeroed (what GNU ld --build-id=sha1 writes). Any other id is part of
// the fingerprint as it is, so two different ids differ.
func buildIDPart(f *elf.File, s *elf.Section, data []byte) string {
	// The note as the file holds it, so every offset below is inside data.
	if s.Offset > uint64(len(data)) || s.FileSize > uint64(len(data))-s.Offset || s.FileSize < 12 {
		return "unreadable"
	}
	b := data[s.Offset : s.Offset+s.FileSize]
	bo := f.ByteOrder
	namesz, descsz := uint64(bo.Uint32(b[0:])), uint64(bo.Uint32(b[4:]))
	descOff := 12 + (namesz+3)&^3
	if descOff+descsz > uint64(len(b)) {
		return "malformed:" + hex.EncodeToString(b)
	}
	hdr := hex.EncodeToString(b[:descOff])
	desc := b[descOff : descOff+descsz]
	if descsz == sha1.Size {
		cp := append([]byte(nil), data...)
		clear(cp[s.Offset+descOff : s.Offset+descOff+descsz])
		if sum := sha1.Sum(cp); bytes.Equal(sum[:], desc) {
			return "header " + hdr + " id = sha1 of the file with the id zeroed"
		}
	}
	return "header " + hdr + " UNVERIFIED id " + hex.EncodeToString(desc)
}

// dwarfParts hashes every debug entry and every line table of f, strings mapped
// by m. Offsets and every other value are hashed as they are.
func dwarfParts(f *elf.File, m func(string) string) (info, line string, err error) {
	// debug/dwarf decodes untrusted bytes; a panic in it is an unreadable file.
	defer func() {
		if r := recover(); r != nil {
			info, line, err = "", "", fmt.Errorf("dwarf decoder panic: %v", r)
		}
	}()
	hi, hl := sha256.New(), sha256.New()
	if err := dwarfDump(f, m, hi, hl); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(hi.Sum(nil)), hex.EncodeToString(hl.Sum(nil)), nil
}

// dwarfDump writes the canonical text of the entries to hi and of the line
// tables to hl.
func dwarfDump(f *elf.File, m func(string) string, hi, hl io.Writer) error {
	d, err := f.DWARF()
	if err != nil {
		return err
	}
	rd := d.Reader()
	dies, rows := 0, 0
	for {
		e, err := rd.Next()
		if err != nil {
			return err
		}
		if e == nil {
			break
		}
		if dies++; dies > maxExplainDIEs {
			return fmt.Errorf("more than %d debug entries", maxExplainDIEs)
		}
		fmt.Fprintf(hi, "%d %v %v\n", e.Offset, e.Tag, e.Children)
		for _, fl := range e.Field {
			switch v := fl.Val.(type) {
			case string:
				fmt.Fprintf(hi, " %v %v s%q\n", fl.Attr, fl.Class, m(v))
			case []byte:
				fmt.Fprintf(hi, " %v %v b%x\n", fl.Attr, fl.Class, v)
			default:
				fmt.Fprintf(hi, " %v %v %T%v\n", fl.Attr, fl.Class, v, v)
			}
		}
		if e.Tag != dwarf.TagCompileUnit {
			continue
		}
		lr, err := d.LineReader(e)
		if err != nil {
			return err
		}
		if lr == nil {
			continue
		}
		fmt.Fprintf(hl, "unit %d\n", e.Offset)
		for _, lf := range lr.Files() {
			if lf != nil {
				fmt.Fprintf(hl, "file %q %d %d\n", m(lf.Name), lf.Mtime, lf.Length)
			}
		}
		var le dwarf.LineEntry
		for {
			err := lr.Next(&le)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if rows++; rows > maxExplainRows {
				return fmt.Errorf("more than %d line rows", maxExplainRows)
			}
			name := ""
			if le.File != nil {
				name = m(le.File.Name)
			}
			fmt.Fprintf(hl, "%x %d %q %d %d %v %v %v %v %d %d %v\n", le.Address, le.OpIndex, name, le.Line, le.Column,
				le.IsStmt, le.BasicBlock, le.PrologueEnd, le.EpilogueBegin, le.ISA, le.Discriminator, le.EndSequence)
		}
	}
	return nil
}

// classify says which class explains the difference between a and b, or why none
// does.
func classify(a, b *fprint) (class, why string) {
	switch {
	case a == nil || b == nil:
		return "", "content not found in a tar stream"
	case a.err != nil:
		return "", "first tree: " + a.err.Error()
	case b.err != nil:
		return "", "second tree: " + b.err.Error()
	case a.kind != b.kind:
		return "", fmt.Sprintf("first is %s, second is %s", a.kind, b.kind)
	case a.kind == "binary":
		return "", "a non-ELF binary file differs"
	}
	var differ []string
	for k, v := range a.parts {
		if w, ok := b.parts[k]; !ok || w != v {
			differ = append(differ, k)
		}
	}
	for k := range b.parts {
		if _, ok := a.parts[k]; !ok {
			differ = append(differ, k)
		}
	}
	if len(differ) > 0 {
		sort.Strings(differ)
		return "", "differs beyond the old prefix in: " + strings.Join(differ, ", ")
	}
	if a.hits == 0 {
		return "", "the bytes differ but the first tree never embeds the old prefix"
	}
	if b.hits > 0 {
		return "", "the second tree still embeds the old prefix"
	}
	if a.kind == "elf" {
		return ClassELFDebugPaths, ""
	}
	return ClassTextPathArgs, ""
}
