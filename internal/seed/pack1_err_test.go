package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// failWriter is a destination that breaks on Write or on Close.
type failWriter struct {
	failWrite, failClose bool
}

func (f failWriter) Write(p []byte) (int, error) {
	if f.failWrite {
		return 0, errors.New("disk full")
	}
	return len(p), nil
}

func (f failWriter) Close() error {
	if f.failClose {
		return errors.New("close refused")
	}
	return nil
}

// lateFailWriter accepts its first ok writes, then breaks.
type lateFailWriter struct{ ok int }

func (f *lateFailWriter) Write(p []byte) (int, error) {
	if f.ok <= 0 {
		return 0, errors.New("disk full")
	}
	f.ok--
	return len(p), nil
}

func (f *lateFailWriter) Close() error { return nil }

var oneRule = []Pack1Rule{{Project: "gnu.org/gcc", Version: "1", Prefixes: []string{"bin"}}}

func TestPack1WithDestinationErrors(t *testing.T) {
	in := func() io.Reader {
		return layer(t, []tent{{name: "usr/bin/gcc", body: strings.Repeat("elf", 1000)}})
	}
	cases := []struct {
		name   string
		create PackCreator
		want   string
	}{
		{"create", func(string, string) (io.WriteCloser, error) { return nil, errors.New("no way") }, "no way"},
		{"write", func(string, string) (io.WriteCloser, error) { return failWriter{failWrite: true}, nil }, "disk full"},
		{"close", func(string, string) (io.WriteCloser, error) { return failWriter{failClose: true}, nil }, "close refused"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep, err := Pack1With(in(), oneRule, c.create)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
			if rep != nil {
				t.Fatalf("a failed pack must not return a report: %+v", rep)
			}
		})
	}
}

func TestPack1WithSymlinkWriteError(t *testing.T) {
	in := layer(t, []tent{{name: "usr/bin/cc", typ: tar.TypeSymlink, link: "gcc"}})
	_, err := Pack1With(in, oneRule, func(string, string) (io.WriteCloser, error) {
		return failWriter{failWrite: true}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("want the write failure, got %v", err)
	}
}

// A body big enough to push gzip output to the destination makes the failure
// surface from tar.Write itself: it must be returned there, naming the entry,
// not deferred to Close.
func TestPack1WriteErrorNamesTheEntry(t *testing.T) {
	body := make([]byte, 1<<20)
	_, _ = rand.New(rand.NewSource(1)).Read(body) // incompressible, so gzip flushes to the destination
	in := layer(t, []tent{{name: "usr/bin/gcc", body: string(body)}})
	// the first write (gzip's own header, flushed with the tar header block) is
	// accepted; the failure comes with the body.
	_, err := Pack1With(in, oneRule, func(string, string) (io.WriteCloser, error) {
		return &lateFailWriter{ok: 1}, nil
	})
	if err == nil || !strings.Contains(err.Error(), "disk full") || !strings.Contains(err.Error(), "usr/bin/gcc") {
		t.Fatalf("want the write failure naming the entry, got %v", err)
	}
}

// The same unencodable-mode refusal for a symlink entry (the header-only path).
func TestPack1UnencodableSymlinkMode(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	h := &tar.Header{Name: "usr/bin/cc", Typeflag: tar.TypeSymlink, Linkname: "gcc", Mode: 1 << 30, Format: tar.FormatGNU}
	if err := tw.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	rep, err := Pack1(bytes.NewReader(b.Bytes()), oneRule, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "usr/bin/cc") || !strings.Contains(err.Error(), "Mode") {
		t.Fatalf("want a refusal naming the entry and the mode, got %v", err)
	}
	if rep != nil {
		t.Fatalf("a refused pack must return no report, got %+v", rep)
	}
}

func TestPack1CorruptTar(t *testing.T) {
	garbage := bytes.Repeat([]byte{0xff}, 1024)
	_, err := Pack1(bytes.NewReader(garbage), oneRule, t.TempDir())
	if err == nil || !strings.HasPrefix(err.Error(), "tar:") {
		t.Fatalf("want a tar: error, got %v", err)
	}
}

// rawEntry is a tar stream cut short on purpose: the header says size bytes,
// the stream carries body, and there is no closing block.
func rawEntry(t *testing.T, name string, size int64, body string) io.Reader {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: size}); err != nil {
		t.Fatal(err)
	}
	if body != "" {
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Flush() // refuses, the entry is short: the bytes written so far are what is wanted
	return bytes.NewReader(b.Bytes())
}

func TestPack1OversizeEntry(t *testing.T) {
	out := t.TempDir()
	_, err := Pack1(rawEntry(t, "usr/bin/gcc", int64(maxTreeEntry)+1, ""), oneRule, out)
	if err == nil || !strings.Contains(err.Error(), "entry limit") {
		t.Fatalf("want the entry limit refusal, got %v", err)
	}
	// exactly at the limit is accepted by the size check: it then fails on the
	// missing body, not on the limit.
	_, err = Pack1(rawEntry(t, "usr/bin/gcc", 100, "0123456789"), oneRule, t.TempDir())
	if err == nil || strings.Contains(err.Error(), "entry limit") {
		t.Fatalf("a truncated body must fail on the read, got %v", err)
	}
	if strings.HasPrefix(err.Error(), "tar:") {
		t.Fatalf("the body read must fail, not the next header: %v", err)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("want unexpected EOF, got %v", err)
	}
}

// archive/tar returns, without making sticky, the error of a header no format
// can encode: Pack1With must refuse it, not count a file it never wrote.
func TestPack1UnencodableMode(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	h := &tar.Header{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 1 << 30, Size: 3, Format: tar.FormatGNU}
	if err := tw.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("elf")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	rep, err := Pack1(bytes.NewReader(b.Bytes()), oneRule, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "usr/bin/gcc") || !strings.Contains(err.Error(), "Mode") {
		t.Fatalf("want a refusal naming the entry and the mode, got %v", err)
	}
	if rep != nil {
		t.Fatalf("a refused pack must return no report, got %+v", rep)
	}
}

func TestPack1RefusesToOverwrite(t *testing.T) {
	out := t.TempDir()
	mk := func() io.Reader { return layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}}) }
	if _, err := Pack1(mk(), oneRule, out); err != nil {
		t.Fatal(err)
	}
	if _, err := Pack1(mk(), oneRule, out); !errors.Is(err, os.ErrExist) {
		t.Fatalf("a second pack over the first must be refused with ErrExist, got %v", err)
	}
}

func TestPack1OutDirUnderAFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}})
	var pe *os.PathError
	if _, err := Pack1(in, oneRule, filepath.Join(f, "sub")); !errors.As(err, &pe) || pe.Op != "mkdir" {
		t.Fatalf("an output directory under a regular file must be refused at mkdir, got %v", err)
	}
}

func TestRelocateLinkerScriptUnchanged(t *testing.T) {
	script := "/* GNU ld script */\nGROUP ( /usr/lib/libc.so.6 )"
	cases := map[string]string{
		"oversize":   script + strings.Repeat(" ", maxLinkerScript),
		"not-script": "GROUP ( /usr/lib/libc.so.6 )",
		"nul":        script + "\x00",
		"no-paths":   "/* GNU ld script */\nGROUP ( libc.so.6 )",
	}
	for name, in := range cases {
		out, changed := RelocateLinkerScript([]byte(in))
		if changed || string(out) != in {
			t.Errorf("%s: must be returned unchanged, got changed=%v %q", name, changed, out)
		}
	}
	// the control: the same script within bounds is rewritten.
	out, changed := RelocateLinkerScript([]byte(script))
	if !changed || strings.Contains(string(out), "/usr/lib") {
		t.Fatalf("control not rewritten: %v %q", changed, out)
	}
	// exactly at the bound is still read.
	edge := script + strings.Repeat(" ", maxLinkerScript-len(script))
	if _, changed := RelocateLinkerScript([]byte(edge)); !changed {
		t.Fatal("a script of exactly maxLinkerScript bytes must be read")
	}
}
