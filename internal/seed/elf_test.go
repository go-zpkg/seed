package seed

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// tinyELF is a header-only 64-bit little-endian ELF file for machine m.
func tinyELF(m uint16) []byte {
	b := make([]byte, 64)
	copy(b, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(b[16:], 1) // ET_REL
	binary.LittleEndian.PutUint16(b[18:], m)
	binary.LittleEndian.PutUint32(b[20:], 1)
	binary.LittleEndian.PutUint16(b[52:], 64)
	return b
}

func member(name string, data []byte) string {
	pad := ""
	if len(data)%2 == 1 {
		pad = "\n"
	}
	return fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "644", len(data)) + string(data) + pad
}

// elf32 is a header-only 32-bit ELF file for machine m in byte order o.
func elf32(o binary.ByteOrder, data byte, m uint16) []byte {
	b := make([]byte, 52)
	copy(b, "\x7fELF\x01")
	b[5], b[6] = data, 1
	o.PutUint16(b[16:], 1)
	o.PutUint16(b[18:], m)
	o.PutUint32(b[20:], 1)
	o.PutUint16(b[40:], 52)
	return b
}

// bigELF64 is a header-only 64-bit big-endian ELF file for machine m.
func bigELF64(m uint16) []byte {
	b := make([]byte, 64)
	copy(b, "\x7fELF\x02\x02\x01")
	binary.BigEndian.PutUint16(b[16:], 1)
	binary.BigEndian.PutUint16(b[18:], m)
	binary.BigEndian.PutUint32(b[20:], 1)
	binary.BigEndian.PutUint16(b[52:], 64)
	return b
}

func writeFiles(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for n, c := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCheckELF(t *testing.T) {
	arm, x86 := string(tinyELF(183)), string(tinyELF(62))
	ar := arMagic + member("/", []byte("idx")) + member("a.o/", []byte(arm)) + member("notes/", []byte("hi"))
	good := writeFiles(t, map[string]string{
		"usr/bin/a": arm, "usr/bin/b": arm, "usr/lib/l.a": ar,
		"etc/text": "x", "empty": "", "script": "#!/bin/sh\n",
	})
	// A symlink is not followed, even to a file of another machine.
	if err := os.Symlink(filepath.Join(writeFiles(t, map[string]string{"x": x86}), "x"), filepath.Join(good, "link")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	n, err := CheckELF(good, "aarch64", 2)
	if err != nil || n != (ELFCount{Files: 2, Members: 1}) {
		t.Fatalf("%+v %v", n, err)
	}
	// Archive members do not make up the minimum.
	if _, err := CheckELF(good, "aarch64", 3); err == nil || !strings.Contains(err.Error(), "fewer than the minimum 3") {
		t.Errorf("minimum: %v", err)
	}
	if _, err := CheckELF(good, "x86_64", 1); err == nil || !strings.Contains(err.Error(), "not EM_X86_64") {
		t.Errorf("other machine: %v", err)
	}

	for _, c := range []struct{ name, content, want string }{
		{"foreign", x86, "not EM_AARCH64"},
		{"truncated", arm[:20], "not readable as ELF"},
		{"magic-only", elfMagic, "not readable as ELF"},
		{"foreign.a", arMagic + member("a.o/", []byte(x86)), "archive member at 8"},
		{"cut.a", arMagic + member("a.o/", []byte(arm))[:80], "bad member size"},
		{"short.a", arMagic + "junk", "header at 8"},
		{"header.a", arMagic + strings.Repeat("x", 60), "bad header"},
		{"size.a", arMagic + fmt.Sprintf("%-48s%-10s`\n", "a/", "-1"), "bad member size"},
		{"badmember.a", arMagic + member("a.o/", []byte(elfMagic)), "not readable as ELF"},
		{"thin.a", thinArMagic, "thin archive"},
		{"nested.a", arMagic + member("in.a/", []byte(arMagic+member("a.o/", []byte(x86)))), "is itself an archive"},
		{"nestedthin.a", arMagic + member("in.a/", []byte(thinArMagic)), "is itself an archive"},
		{"bsd.a", arMagic + member("#1/4", []byte("a.o\x00"+x86)), "BSD long member name"},
		{"class32", string(elf32(binary.LittleEndian, 1, 183)), "not 64-bit little-endian"},
		{"big32", string(elf32(binary.BigEndian, 2, 183)), "not 64-bit little-endian"},
		{"big64", string(bigELF64(183)), "not 64-bit little-endian"},
		{"class32.a", arMagic + member("a.o/", elf32(binary.LittleEndian, 1, 183)), "not 64-bit little-endian"},
	} {
		dir := writeFiles(t, map[string]string{"ok": arm, c.name: c.content})
		if _, err := CheckELF(dir, "aarch64", 1); err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), c.name) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}

	if _, err := CheckELF(good, "riscv64", 1); err == nil || !strings.Contains(err.Error(), `unknown machine "riscv64"`) {
		t.Errorf("unknown machine: %v", err)
	}
	if _, err := CheckELF(good, "aarch64", 0); err == nil {
		t.Error("a minimum of zero accepted")
	}
	if _, err := CheckELF(filepath.Join(good, "absent"), "aarch64", 1); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("absent tree: %v", err)
	}
	// Not even a file that would pass on its own is a tree.
	for _, p := range []string{"etc/text", "usr/bin/a"} {
		if _, err := CheckELF(filepath.Join(good, p), "aarch64", 1); err == nil || !strings.Contains(err.Error(), "is not a directory") {
			t.Errorf("%s as the tree: %v", p, err)
		}
	}
}

// badReads serves data and then, from offset at on, the error err.
type badReads struct {
	data []byte
	at   int64
	err  error
}

func (f badReads) ReadAt(p []byte, off int64) (int, error) {
	if off >= f.at {
		return 0, f.err
	}
	return bytes.NewReader(f.data).ReadAt(p, off)
}

// badStat is a file that reads well and fails to Stat. It returns a FileInfo
// beside the error, so that going on despite the error gives a wrong answer
// rather than a crash.
type badStat struct {
	*os.File
	err error
}

func (f badStat) Stat() (fs.FileInfo, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return fi, f.err
}

// A read that fails is reported as itself, not judged by what it left behind.
func TestCheckELFReadErrors(t *testing.T) {
	boom := errors.New("boom")
	var n ELFCount
	arm := machines["aarch64"]
	dir := writeFiles(t, map[string]string{"a": string(tinyELF(183))})
	open := openChecked
	defer func() { openChecked = open }()
	openChecked = func(p string) (openedFile, error) {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		return badStat{File: f, err: boom}, nil
	}
	if _, err := CheckELF(dir, "aarch64", 1); !errors.Is(err, boom) {
		t.Errorf("stat: %v", err)
	}
	if err := checkObject(badReads{err: boom}, 8, arm, &n); !errors.Is(err, boom) {
		t.Errorf("magic: %v", err)
	}
	ar := []byte(arMagic + member("a.o/", tinyELF(183)))
	if err := checkObject(badReads{data: ar, at: 8, err: boom}, int64(len(ar)), arm, &n); !errors.Is(err, boom) {
		t.Errorf("archive header: %v", err)
	}
	// The member's content starts after the archive magic and its header.
	data := int64(len(arMagic) + arHeaderLen)
	if err := checkObject(badReads{data: ar, at: data, err: boom}, int64(len(ar)), arm, &n); !errors.Is(err, boom) {
		t.Errorf("member magic: %v", err)
	}
}

// A file or directory that cannot be read is not a file that passed.
func TestCheckELFUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("mode bits do not forbid reading here")
	}
	for _, name := range []string{"f", "d"} {
		dir := writeFiles(t, map[string]string{"ok": string(tinyELF(183)), "f": "x", "d/x": "x"})
		p := filepath.Join(dir, name)
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		_, err := CheckELF(dir, "aarch64", 1)
		_ = os.Chmod(p, 0o755)
		if !errors.Is(err, fs.ErrPermission) {
			t.Errorf("unreadable %s: %v", name, err)
		}
	}
}

func FuzzCheckELFObject(f *testing.F) {
	arm := tinyELF(183)
	f.Add(arm)
	f.Add([]byte(arMagic + member("a.o/", arm) + member("/", []byte("i"))))
	f.Add([]byte(thinArMagic))
	f.Add([]byte(arMagic + fmt.Sprintf("%-48s%-10s`\n", "a/", "9999999999")))
	f.Fuzz(func(t *testing.T, b []byte) {
		var n ELFCount
		_ = checkObject(strings.NewReader(string(b)), int64(len(b)), machines["aarch64"], &n)
	})
}
