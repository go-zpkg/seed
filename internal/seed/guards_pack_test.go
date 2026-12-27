package seed

// The file name sorts ahead of the other pack1 and packlock tests on purpose:
// a lost refusal then fails here, on an assertion, before a later test reaches
// the same input and crashes the test binary.

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noCrash runs f and reports a panic as a test failure.
func noCrash(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("must refuse, not panic: %v", r)
		}
	}()
	f()
}

func TestPack1ReturnsTheCreateFailure(t *testing.T) {
	boom := errors.New("no way")
	noCrash(t, func() {
		rep, err := Pack1With(layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}}), []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"bin"}}},
			func(string, string) (io.WriteCloser, error) { return nil, boom })
		if !errors.Is(err, boom) || rep != nil {
			t.Fatalf("Pack1With = %+v, %v; want the create error and no report", rep, err)
		}
	})
}

func TestPack1RefusesAnUnreadableHeader(t *testing.T) {
	noCrash(t, func() {
		rep, err := Pack1With(bytes.NewReader(bytes.Repeat([]byte{0xff}, 1024)), nil, toNowhere)
		if err == nil || !strings.HasPrefix(err.Error(), "tar:") || rep != nil {
			t.Fatalf("Pack1With = %+v, %v; want a tar: error and no report", rep, err)
		}
	})
}

var libcRule = []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"lib"}}}

// A linker script is buffered: a body cut short must be refused there, naming
// the entry, not by whatever the tar reader says next.
func TestPack1TruncatedLinkerScriptNamesTheEntry(t *testing.T) {
	rep, err := Pack1With(rawEntry(t, "usr/lib/libc.so", 1000, strings.Repeat("x", 100)), libcRule, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "usr/lib/libc.so") || !errors.Is(err, io.ErrUnexpectedEOF) || rep != nil {
		t.Fatalf("Pack1With = %+v, %v; want unexpected EOF naming the entry", rep, err)
	}
}

// The buffered path has its own WriteHeader: a refused header is not sticky in
// archive/tar, so losing that check would drop the script silently.
func TestPack1UnencodableLinkerScript(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	h := &tar.Header{Name: "usr/lib/libc.so", Typeflag: tar.TypeReg, Mode: 1 << 30, Size: 3, Format: tar.FormatGNU}
	if err := tw.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("elf")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	rep, err := Pack1With(bytes.NewReader(b.Bytes()), libcRule, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "usr/lib/libc.so") || !strings.Contains(err.Error(), "Mode") || rep != nil {
		t.Fatalf("Pack1With = %+v, %v; want a refusal naming the entry and the mode", rep, err)
	}
}

// brokenAfterHeader accepts one write, gzip's own header, and remembers that it
// refused a later one.
type brokenAfterHeader struct {
	started, broken bool
}

func (b *brokenAfterHeader) Write(p []byte) (int, error) {
	if b.started {
		b.broken = true
		return 0, errors.New("disk full")
	}
	b.started = true
	return len(p), nil
}

func (b *brokenAfterHeader) Close() error { return nil }

// A destination that breaks while a linker script is written stops the split
// there: the next entry must not be reached. The compressor hands its window
// (65535 bytes) over only once it is full, so the size of the entry before the
// script is varied, one tar block at a time, until the window fills in each of
// the places it can: the script's header, its body (longer than a tar block, so
// that some size stops inside it), or elsewhere.
func TestPack1LinkerScriptWriteErrorStopsTheSplit(t *testing.T) {
	noise := make([]byte, 128*512)
	_, _ = rand.New(rand.NewSource(1)).Read(noise)
	script := "/* GNU ld script " + strings.Repeat("x", 1024) + " */ GROUP ( libc.so.6 )"
	rules := []Pack1Rule{libcRule[0], {Project: "q", Version: "1", Prefixes: []string{"bin"}}}
	named, later := 0, 0
	for n := 116 * 512; n <= len(noise); n += 512 {
		in := layer(t, []tent{
			{name: "usr/lib/a.o", body: string(noise[:n])},
			{name: "usr/lib/libc.so", body: script},
			{name: "usr/bin/next", body: "x"},
		})
		dst := &brokenAfterHeader{}
		rep, err := Pack1With(in, rules, func(project, _ string) (io.WriteCloser, error) {
			if project == "p" {
				return dst, nil
			}
			if dst.broken {
				t.Fatalf("n=%d: the next entry is reached after a failed write", n)
			}
			return failWriter{}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "disk full") || rep != nil {
			t.Fatalf("n=%d: Pack1With = %+v, %v; want the write failure", n, rep, err)
		}
		if strings.HasPrefix(err.Error(), `"usr/lib/libc.so": disk full`) {
			named++
		} else {
			later++
		}
	}
	if named < 2 || later == 0 { // one size for the header, at least one for the body
		t.Fatalf("the sizes no longer straddle the script: %d failures on it, %d elsewhere", named, later)
	}
}

func TestListPacksReturnsTheWalkError(t *testing.T) {
	noCrash(t, func() {
		packs, err := ListPacks(filepath.Join(t.TempDir(), "absent"))
		if !errors.Is(err, fs.ErrNotExist) || packs != nil {
			t.Fatalf("ListPacks = %v, %v; want not-exist and no packs", packs, err)
		}
	})
}

func TestListPacksRefusesATarballOutsideAProject(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "v1.tar.gz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	noCrash(t, func() {
		packs, err := ListPacks(dir)
		if err == nil || !strings.Contains(err.Error(), "is not <project>/v<version>.tar.gz") || packs != nil {
			t.Fatalf("ListPacks = %v, %v; want the layout refusal", packs, err)
		}
	})
}

func TestWriteLockRefusesNoLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "seed.lock")
	noCrash(t, func() {
		if err := WriteLock(p, nil); err == nil {
			t.Fatal("WriteLock(nil) must be refused")
		}
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("nothing may be written, stat: %v", err)
		}
	})
}
