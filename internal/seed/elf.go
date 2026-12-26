package seed

import (
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	elfMagic    = "\x7fELF"
	arMagic     = "!<arch>\n"
	thinArMagic = "!<thin>\n"
	arHeaderLen = 60
)

// ELFCount is what CheckELF read.
type ELFCount struct {
	Files   int // regular files that are ELF
	Members int // ELF members of ar archives
}

// machines are the names CheckELF accepts.
var machines = map[string]elf.Machine{"aarch64": elf.EM_AARCH64, "x86_64": elf.EM_X86_64}

// openedFile is what CheckELF needs of a file it opened.
type openedFile interface {
	io.ReaderAt
	io.Closer
	Stat() (fs.FileInfo, error)
}

// openChecked is os.Open, replaceable so that a test can make Stat fail.
var openChecked = func(p string) (openedFile, error) { return os.Open(p) }

// CheckELF requires every ELF file under dir, and every ELF member of an ar
// archive under it, to be a 64-bit little-endian object for machine. A file
// that starts with the ELF magic and cannot be read as ELF is an error, as is
// an archive that cannot be walked, holds another archive or uses BSD long
// names. Content is recognised by its magic only: an object in another format,
// or inside a compressed or other container, is not looked at. Symlinks are
// not followed: what they name is visited in its place or lies outside the
// tree. Fewer than minFiles ELF files is an error: a check that found nothing
// has not checked.
func CheckELF(dir, machine string, minFiles int) (ELFCount, error) {
	var n ELFCount
	want, ok := machines[machine]
	if !ok {
		return n, fmt.Errorf("unknown machine %q: aarch64 or x86_64", machine)
	}
	if minFiles < 1 {
		return n, fmt.Errorf("minimum of %d ELF files: it must be at least 1", minFiles)
	}
	root, err := os.Stat(dir)
	if err != nil {
		return n, err
	}
	if !root.IsDir() {
		return n, fmt.Errorf("%s is not a directory", dir)
	}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := openChecked(p)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if err := checkObject(f, fi.Size(), want, &n); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		return nil
	})
	if err != nil {
		return n, err
	}
	if n.Files < minFiles {
		return n, fmt.Errorf("%s: %d ELF files, fewer than the minimum %d", dir, n.Files, minFiles)
	}
	return n, nil
}

// checkObject judges one regular file by its magic.
func checkObject(r io.ReaderAt, size int64, want elf.Machine, n *ELFCount) error {
	head := make([]byte, len(arMagic))
	k, err := r.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	switch s := string(head[:k]); {
	case strings.HasPrefix(s, elfMagic):
		if err := checkMachine(r, want); err != nil {
			return err
		}
		n.Files++
	case s == arMagic:
		return checkArchive(r, size, want, n)
	case s == thinArMagic:
		return errors.New("thin archive: its members are not in it")
	}
	return nil
}

func checkMachine(r io.ReaderAt, want elf.Machine) error {
	f, err := elf.NewFile(r)
	if err != nil {
		return fmt.Errorf("ELF magic but not readable as ELF: %w", err)
	}
	if f.Machine != want {
		return fmt.Errorf("ELF file for %s, not %s", f.Machine, want)
	}
	// Both accepted machines are 64-bit little-endian; e_machine alone does
	// not say so.
	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("ELF file is %s %s, not 64-bit little-endian", f.Class, f.Data)
	}
	return nil
}

// checkArchive walks a System V / GNU ar archive and judges every member that
// starts with the ELF magic. The symbol and long-name tables are not ELF.
func checkArchive(r io.ReaderAt, size int64, want elf.Machine, n *ELFCount) error {
	hdr := make([]byte, arHeaderLen)
	for off := int64(len(arMagic)); off < size; {
		if _, err := r.ReadAt(hdr, off); err != nil {
			return fmt.Errorf("archive: header at %d: %w", off, err)
		}
		if string(hdr[58:]) != "`\n" {
			return fmt.Errorf("archive: bad header at %d", off)
		}
		ml, err := strconv.ParseInt(strings.TrimRight(string(hdr[48:58]), " "), 10, 64)
		data := off + arHeaderLen
		if err != nil || ml < 0 || ml > size-data {
			return fmt.Errorf("archive: bad member size at %d", off)
		}
		// A BSD long name is stored in front of the member's content, which
		// would hide what the member is.
		if strings.HasPrefix(string(hdr[:16]), "#1/") {
			return fmt.Errorf("archive: BSD long member name at %d", off)
		}
		m := io.NewSectionReader(r, data, ml)
		magic := make([]byte, len(arMagic))
		got, err := m.ReadAt(magic, 0)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("archive: member at %d: %w", off, err)
		}
		if s := string(magic[:got]); s == arMagic || s == thinArMagic {
			return fmt.Errorf("archive member at %d is itself an archive", off)
		}
		head := make([]byte, len(elfMagic))
		if k, _ := m.ReadAt(head, 0); string(head[:k]) == elfMagic {
			if err := checkMachine(m, want); err != nil {
				return fmt.Errorf("archive member at %d: %w", off, err)
			}
			n.Members++
		}
		off = data + ml + ml%2 // members start on even offsets
	}
	return nil
}
