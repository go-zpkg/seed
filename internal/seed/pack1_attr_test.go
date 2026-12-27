package seed

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// countingReader records how many bytes the tar reader has consumed, so a test
// can tell which entry was being processed when a failure was injected.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// hookFailWriter accepts its first ok writes, then breaks and notes how far the
// input had been read at that moment.
type hookFailWriter struct {
	ok   int
	in   *countingReader
	at   *int
	done *bool
}

func (f *hookFailWriter) Write(p []byte) (int, error) {
	if f.ok <= 0 {
		if !*f.done {
			*f.done = true
			*f.at = f.in.n
		}
		return 0, errors.New("disk full")
	}
	f.ok--
	return len(p), nil
}

func (f *hookFailWriter) Close() error { return nil }

func libLayer(t *testing.T, n int) ([]byte, int) {
	t.Helper()
	rnd := rand.New(rand.NewSource(7))
	var es []tent
	for i := 0; i < n; i++ {
		body := make([]byte, 4000) // under maxLinkerScript: buffered; random: gzip must flush
		_, _ = rnd.Read(body)
		es = append(es, tent{name: fmt.Sprintf("usr/lib/f%02d", i), body: string(body)})
	}
	b, err := io.ReadAll(layer(t, es))
	if err != nil {
		t.Fatal(err)
	}
	return b, 512 + 4096 // header + padded body
}

var libRule = []Pack1Rule{{Project: "gnu.org/gcc", Version: "1", Prefixes: []string{"lib"}}}

// A destination that breaks while a buffered lib/ file is being written must
// fail the run at that entry, not at some later one or at Close.
func TestPack1LibWriteFailureNamesTheEntry(t *testing.T) {
	const n = 24
	data, per := libLayer(t, n)
	named := 0
	for ok := 0; ok <= 4; ok++ {
		in := &countingReader{r: bytes.NewReader(data)}
		at, done := 0, false
		_, err := Pack1With(in, libRule, func(string, string) (io.WriteCloser, error) {
			return &hookFailWriter{ok: ok, in: in, at: &at, done: &done}, nil
		})
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("ok=%d: want the write failure, got %v", ok, err)
		}
		if !done {
			continue
		}
		want := fmt.Sprintf("usr/lib/f%02d", (at-1)/per)
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ok=%d: failure at input offset %d, want it to name %s, got %v", ok, at, want, err)
		}
		named++
	}
	if named == 0 {
		t.Fatal("no failure was injected while an entry was in flight")
	}
}

type errAfter struct{}

func (errAfter) Read([]byte) (int, error) { return 0, errors.New("link down") }

// A read error in the middle of a buffered lib/ file names that file.
func TestPack1LibReadFailureNamesTheEntry(t *testing.T) {
	defer answers(t)
	data, per := libLayer(t, 3)
	cut := per + 512 + 100
	_, err := Pack1With(io.MultiReader(bytes.NewReader(data[:cut]), errAfter{}), libRule, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "link down") || !strings.Contains(err.Error(), "usr/lib/f01") {
		t.Fatalf("want the read failure naming usr/lib/f01, got %v", err)
	}
}

func skipUnlessPermissionsBind(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not bind here")
	}
}

func restoreMode(t *testing.T, p string) {
	t.Helper()
	t.Cleanup(func() { _ = os.Chmod(p, 0o755) })
}

func stageOf(t *testing.T, out string) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(out, ".pack1-*"))
	if err != nil || len(m) != 1 {
		t.Fatalf("want one staging directory in %s, got %v (%v)", out, m, err)
	}
	return m[0]
}

var stageLayer = func(t *testing.T) io.Reader {
	return layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}})
}

func TestPack1StagedOutDirErrorsAreTold(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Pack1Staged(stageLayer(t), oneRule, filepath.Join(f, "sub"), nil)
	if !failedIn(err, "mkdir") || strings.Contains(err.Error(), ".pack1-") {
		t.Fatalf("the failure must come from creating --out, got %v", err)
	}
}

func TestPack1StagedUnreadableOutDir(t *testing.T) {
	out := t.TempDir()
	orig := listDir
	t.Cleanup(func() { listDir = orig })
	listDir = func(name string) ([]os.DirEntry, error) {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	_, err := Pack1Staged(stageLayer(t), oneRule, out, nil)
	if !failedIn(err, "open") || strings.Contains(err.Error(), ".pack1-") {
		t.Fatalf("want the failure to list --out, got %v", err)
	}
}

func TestPack1StagedCannotCreateTheStage(t *testing.T) {
	skipUnlessPermissionsBind(t)
	out := t.TempDir()
	restoreMode(t, out)
	if err := os.Chmod(out, 0o555); err != nil {
		t.Fatal(err)
	}
	_, err := Pack1Staged(stageLayer(t), oneRule, out, nil)
	if err == nil || !strings.Contains(err.Error(), ".pack1-") {
		t.Fatalf("want a refusal to create the staging directory, got %v", err)
	}
}

func TestPack1StagedUnreadableStage(t *testing.T) {
	skipUnlessPermissionsBind(t)
	out := t.TempDir()
	_, err := Pack1Staged(stageLayer(t), oneRule, out, func() error {
		s := stageOf(t, out)
		restoreMode(t, s)
		return os.Chmod(s, 0o311)
	})
	// the walk fails, and so does removing the stage: both are told.
	if err == nil || strings.Count(err.Error(), "permission denied") < 2 {
		t.Fatalf("want the walk failure and the cleanup failure, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(out, "gnu.org")); serr == nil {
		t.Fatal("nothing may be promoted from an unreadable stage")
	}
}

// stagedPacks returns a staging directory holding the packs of stageLayer, as
// Pack1Staged leaves it just before promote moves them into --out.
func stagedPacks(t *testing.T) string {
	t.Helper()
	stage := t.TempDir()
	if _, err := Pack1With(stageLayer(t), oneRule, dirCreator(stage)); err != nil {
		t.Fatal(err)
	}
	return stage
}

func TestPack1StagedPromoteErrors(t *testing.T) {
	t.Run("lstat", func(t *testing.T) {
		out := t.TempDir()
		if err := os.WriteFile(filepath.Join(out, "gnu.org"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := promote(stagedPacks(t), out)
		if !failedIn(err, "lstat") {
			t.Fatalf("want the lstat failure, got %v", err)
		}
	})
	t.Run("mkdir", func(t *testing.T) {
		// a dangling symlink where the project directory must go: lstat of
		// what lies beyond it says "not found", and creating the directory
		// then fails, whoever runs the test.
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges here")
		}
		out := t.TempDir()
		if err := os.Symlink(filepath.Join(out, "nowhere"), filepath.Join(out, "gnu.org")); err != nil {
			t.Fatal(err)
		}
		err := promote(stagedPacks(t), out)
		if !failedIn(err, "mkdir") {
			t.Fatalf("want the mkdir failure, got %v", err)
		}
	})
	t.Run("rename", func(t *testing.T) {
		skipUnlessPermissionsBind(t)
		out := t.TempDir()
		dir := filepath.Join(out, "gnu.org", "gcc")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		restoreMode(t, dir)
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		err := promote(stagedPacks(t), out)
		if !failedIn(err, "rename") {
			t.Fatalf("want the rename failure, got %v", err)
		}
	})
}

// failedIn reports whether err carries a path error of the given operation.
// The message cannot be matched: the temp directory is named after the test.
func failedIn(err error, op string) bool {
	var pe *os.PathError
	var le *os.LinkError
	return errors.As(err, &pe) && pe.Op == op || errors.As(err, &le) && le.Op == op
}
