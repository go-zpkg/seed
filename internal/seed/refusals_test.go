package seed

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// noPanic runs f and turns a panic into a failed assertion: a guard that keeps
// a program from crashing must be held by a test that says so.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s: panicked: %v", what, r)
		}
	}()
	f()
}

// unreadable makes p unreadable, or skips when this account or system cannot.
func unreadable(t *testing.T, p string) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions do not bind this account")
	}
	if err := os.Chmod(p, 0); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Chmod(p, 0o755) })
	if f, err := os.Open(p); err == nil {
		f.Close()
		t.Skip("mode 0 is still readable here")
	}
}

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestIsHex40(t *testing.T) {
	a := strings.Repeat("a", 40)
	for s, want := range map[string]bool{
		a: true, "": false, a[:39]: false, a + "a": false,
		a[:39] + "g": false, a[:39] + "A": false, strings.Repeat("0", 40): true,
	} {
		if got := isHex40(s); got != want {
			t.Errorf("isHex40(%q) = %v", s, got)
		}
	}
}

func TestParseSubmoduleStatusShortLine(t *testing.T) {
	noPanic(t, "short status line", func() {
		if _, err := ParseSubmoduleStatus(strings.NewReader("  abc\n")); err == nil {
			t.Error("a short line was accepted")
		}
	})
	// 42 bytes: a full commit and the separator, but no path at all.
	short := " " + strings.Repeat("a", 40) + " "
	if _, err := ParseSubmoduleStatus(strings.NewReader(short + "\n")); err == nil || !strings.Contains(err.Error(), "too short") {
		t.Errorf("a status line without a path: %v", err)
	}
}

func TestHeadCommitRefusals(t *testing.T) {
	if _, err := HeadCommit(t.TempDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no .git/HEAD: %v", err)
	}
	d := t.TempDir()
	write(t, filepath.Join(d, ".git", "HEAD"), "abcdef\n")
	if _, err := HeadCommit(d); err == nil || !strings.Contains(err.Error(), "detached") {
		t.Errorf("short HEAD: %v", err)
	}
	write(t, filepath.Join(d, ".git", "HEAD"), strings.Repeat("b", 40)+"\n")
	if got, err := HeadCommit(d); err != nil || got != strings.Repeat("b", 40) {
		t.Errorf("full HEAD: %q %v", got, err)
	}
}

func seedSubs() []Submodule {
	return []Submodule{{Commit: strings.Repeat("a", 40), Path: "seeds/bootstrap-seeds"}}
}

func TestSeedFilesOrderAndSkips(t *testing.T) {
	lb := t.TempDir()
	root := filepath.Join(lb, "seeds", "bootstrap-seeds")

	noPanic(t, "missing seed directory", func() {
		if _, err := SeedFiles(lb, seedSubs()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("missing directory: %v", err)
		}
	})
	if _, err := SeedFiles(lb, nil); err == nil {
		t.Error("no bootstrap-seeds submodule accepted")
	}

	// Only git metadata: no seed at all.
	write(t, filepath.Join(root, ".git"), "gitdir: ../../.git/modules/x\n")
	if _, err := SeedFiles(lb, seedSubs()); err == nil || !strings.Contains(err.Error(), "no files") {
		t.Errorf("empty seed: %v", err)
	}

	if err := os.Remove(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "hex0"), "abc")
	write(t, filepath.Join(root, "POSIX", "x86", "kaem"), "kk")
	write(t, filepath.Join(root, ".git", "config"), "ignored")
	got, err := SeedFiles(lb, seedSubs())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range got {
		names = append(names, f.Name)
		if f.Size == 0 || len(f.SHA256) != 64 {
			t.Errorf("%s: size %d sum %q", f.Name, f.Size, f.SHA256)
		}
	}
	if strings.Join(names, ",") != "POSIX/x86/kaem,hex0" {
		t.Errorf("files %v", names)
	}
}

func TestSeedFilesRefusals(t *testing.T) {
	setup := func(t *testing.T) (string, string) {
		lb := t.TempDir()
		root := filepath.Join(lb, "seeds", "bootstrap-seeds")
		write(t, filepath.Join(root, "hex0"), "abc")
		return lb, root
	}
	t.Run("symlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip()
		}
		lb, root := setup(t)
		if err := os.Symlink("hex0", filepath.Join(root, "link")); err != nil {
			t.Skip(err)
		}
		if _, err := SeedFiles(lb, seedSubs()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("symlinked seed file: %v", err)
		}
	})
	t.Run("unreadable file", func(t *testing.T) {
		lb, root := setup(t)
		unreadable(t, filepath.Join(root, "hex0"))
		if _, err := SeedFiles(lb, seedSubs()); err == nil {
			t.Error("unreadable seed file accepted")
		}
	})
	t.Run("unreadable directory", func(t *testing.T) {
		lb, root := setup(t)
		write(t, filepath.Join(root, "sub", "f"), "x")
		unreadable(t, filepath.Join(root, "sub"))
		if _, err := SeedFiles(lb, seedSubs()); err == nil {
			t.Error("unreadable seed directory accepted")
		}
	})
}

func TestParseLineFieldCounts(t *testing.T) {
	sum := strings.Repeat("a", 64)
	for _, line := range []string{
		"f", "f u", "f u " + sum + " n extra", // file: 1, 2 and 5 fields
		"g r", "g r h", "g r h " + sum + " n extra", // git: 2, 3 and 6 fields
	} {
		noPanic(t, line, func() {
			if _, ok, err := ParseLine(line); err == nil || ok {
				t.Errorf("%q: accepted (ok=%v err=%v)", line, ok, err)
			}
		})
	}
	noPanic(t, "empty line", func() {
		if _, ok, err := ParseLine("  \t "); ok || err != nil {
			t.Errorf("blank line: ok=%v err=%v", ok, err)
		}
	})
	// The edges that are accepted.
	for _, line := range []string{
		"f u " + sum, "f u " + sum + " n",
		"g r h " + sum, "g r h " + sum + " n",
	} {
		if _, ok, err := ParseLine(line); err != nil || !ok {
			t.Errorf("%q refused: ok=%v err=%v", line, ok, err)
		}
	}
}

func TestParseSourcesLongLine(t *testing.T) {
	_, err := ParseSources(strings.NewReader(strings.Repeat("a", maxLine+100) + "\n"))
	if !errors.Is(err, bufio.ErrTooLong) {
		t.Errorf("over-long line: %v", err)
	}
}

func TestReadStepsRefusals(t *testing.T) {
	sum := strings.Repeat("a", 64)
	if _, err := ReadSteps(filepath.Join(t.TempDir(), "[")); !errors.Is(err, filepath.ErrBadPattern) {
		t.Errorf("bad glob pattern: %v", err)
	}
	if _, err := ReadSteps(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a live-bootstrap") {
		t.Errorf("empty checkout: %v", err)
	}

	bad := t.TempDir()
	write(t, filepath.Join(bad, "steps", "s1", "sources"), "f u "+sum+"\nnot a line\n")
	if _, err := ReadSteps(bad); err == nil || !strings.Contains(err.Error(), filepath.Join("steps", "s1", "sources")) {
		t.Errorf("bad line: %v", err)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "steps", "s1", "sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSteps(dir); err == nil {
		t.Error("a directory named sources was read as a file")
	}

	un := t.TempDir()
	write(t, filepath.Join(un, "steps", "s1", "sources"), "f u "+sum+"\n")
	unreadable(t, filepath.Join(un, "steps", "s1", "sources"))
	if _, err := ReadSteps(un); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("unreadable sources: %v", err)
	}
}

func TestMeasureMirrorRefusals(t *testing.T) {
	if _, err := MeasureMirror(filepath.Join(t.TempDir(), "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing mirror: %v", err)
	}
	d := t.TempDir()
	write(t, filepath.Join(d, "f"), "x")
	unreadable(t, filepath.Join(d, "f"))
	if _, err := MeasureMirror(d); err == nil {
		t.Error("unreadable mirror file accepted")
	}
}

func TestHashFileRefusals(t *testing.T) {
	d := t.TempDir()
	if _, _, err := hashFile(filepath.Join(d, "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, _, err := hashFile(d); err == nil {
		t.Error("a directory was hashed")
	}
	write(t, filepath.Join(d, "f"), "abc")
	sum, n, err := hashFile(filepath.Join(d, "f"))
	if err != nil || n != 3 || sum != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("hashFile = %s %d %v", sum, n, err)
	}
}

// failReader fails every read with err.
type failReader struct{ err error }

func (f *failReader) Read([]byte) (int, error) { return 0, f.err }

// budgetWriter accepts left bytes, then fails.
type budgetWriter struct{ left int }

func (b *budgetWriter) Write(p []byte) (int, error) {
	if len(p) > b.left {
		return 0, errors.New("budget spent")
	}
	b.left -= len(p)
	return len(p), nil
}

func TestTarDirRefusals(t *testing.T) {
	if err := TarDir(io.Discard, filepath.Join(t.TempDir(), "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing directory: %v", err)
	}

	one := t.TempDir()
	write(t, filepath.Join(one, "z"), "zz")
	if err := TarDir(&budgetWriter{left: 0}, one); err == nil {
		t.Error("a failing writer was not reported at the header")
	}
	if err := TarDir(&budgetWriter{left: 512}, one); err == nil {
		t.Error("a failing writer was not reported in the body")
	}

	t.Run("unreadable file", func(t *testing.T) {
		d := t.TempDir()
		write(t, filepath.Join(d, "z"), "zz")
		unreadable(t, filepath.Join(d, "z"))
		if err := TarDir(io.Discard, d); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("unreadable file: %v", err)
		}
	})
	t.Run("open and read failures", func(t *testing.T) {
		old := openFile
		t.Cleanup(func() { openFile = old })
		boom := errors.New("injected open")
		openFile = func(string) (io.ReadCloser, error) { return nil, boom }
		if err := TarDir(io.Discard, one); !errors.Is(err, boom) {
			t.Errorf("open failure: %v", err)
		}
		rerr := errors.New("injected read")
		openFile = func(string) (io.ReadCloser, error) {
			return io.NopCloser(&failReader{rerr}), nil
		}
		if err := TarDir(io.Discard, one); !errors.Is(err, rerr) {
			t.Errorf("read failure: %v", err)
		}
	})
	t.Run("header refused without a sticky error", func(t *testing.T) {
		d := t.TempDir()
		if err := os.Symlink("x", filepath.Join(d, "l")); err != nil {
			t.Skip(err)
		}
		old := readlink
		t.Cleanup(func() { readlink = old })
		readlink = func(string) (string, error) { return "a\x00b", nil }
		if err := TarDir(io.Discard, d); err == nil {
			t.Error("a header the tar writer refuses was dropped silently")
		}
	})
	t.Run("unreadable directory", func(t *testing.T) {
		d := t.TempDir()
		write(t, filepath.Join(d, "sub", "z"), "zz")
		unreadable(t, filepath.Join(d, "sub"))
		if err := TarDir(io.Discard, d); err == nil {
			t.Error("unreadable directory archived")
		}
	})
	t.Run("size bound", func(t *testing.T) {
		old := maxTarEntry
		t.Cleanup(func() { maxTarEntry = old })
		maxTarEntry = 2 // "zz" is exactly at the bound: kept
		if err := TarDir(io.Discard, one); err != nil {
			t.Errorf("a file at the bound refused: %v", err)
		}
		maxTarEntry = 1
		if err := TarDir(io.Discard, one); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Errorf("a file over the bound: %v", err)
		}
	})
	t.Run("readlink", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip()
		}
		d := t.TempDir()
		if err := os.Symlink("target", filepath.Join(d, "l")); err != nil {
			t.Skip(err)
		}
		var ok bytes.Buffer
		if err := TarDir(&ok, d); err != nil || ok.Len() == 0 {
			t.Fatalf("symlink kept as a link: %v", err)
		}
		old := readlink
		t.Cleanup(func() { readlink = old })
		readlink = func(string) (string, error) { return "", errors.New("injected") }
		if err := TarDir(io.Discard, d); err == nil {
			t.Error("a readlink failure was not reported")
		}
	})
}

func TestImpossiblePanics(t *testing.T) {
	if impossible(7, nil) != 7 {
		t.Error("value lost")
	}
	defer func() {
		if r := recover(); r == nil || !strings.Contains(r.(string), "boom") {
			t.Errorf("recovered %v", r)
		}
	}()
	impossible(0, errors.New("boom"))
}

type failingTransport struct{ fail func(*http.Request) bool }

func (f failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.fail(r) {
		return nil, errors.New("injected network failure")
	}
	return http.DefaultTransport.RoundTrip(r)
}

func payloadFile(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	if err := TarDir(&b, tree(t)); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "p.tar")
	write(t, f, b.String())
	return f
}

func TestPublishRefusals(t *testing.T) {
	srv := httptest.NewServer(registry.New())
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	_, key := testKey(t)
	pf := payloadFile(t)
	pred := map[string]any{"a": "b"}

	t.Run("malformed reference", func(t *testing.T) {
		_, err := Publish(Target{Ref: "::not a ref::"}, pf, nil, key)
		if err == nil || !strings.Contains(err.Error(), "reference") || strings.Contains(err.Error(), "must carry") {
			t.Errorf("%v", err)
		}
	})
	t.Run("digest reference", func(t *testing.T) {
		_, err := Publish(Target{Ref: host + "/o/r@sha256:" + strings.Repeat("a", 64)}, pf, nil, key)
		if err == nil || !strings.Contains(err.Error(), "must carry a tag") {
			t.Errorf("%v", err)
		}
	})
	t.Run("missing payload", func(t *testing.T) {
		noPanic(t, "missing payload", func() {
			if _, err := Publish(Target{Ref: host + "/o/r:t"}, filepath.Join(t.TempDir(), "none"), nil, key); err == nil {
				t.Error("a missing payload was published")
			}
		})
	})
	t.Run("unserialisable predicate", func(t *testing.T) {
		_, err := Publish(Target{Ref: host + "/o/pred:t"}, pf, map[string]any{"x": make(chan int)}, key)
		if err == nil || strings.Contains(err.Error(), "push") {
			t.Errorf("%v", err)
		}
	})

	failOn := func(sub string) []remote.Option {
		return []remote.Option{remote.WithTransport(failingTransport{func(r *http.Request) bool {
			return strings.Contains(r.URL.Path, sub)
		}})}
	}
	for _, c := range []struct{ sub, want string }{
		{"/v2/", "push " + "HOST/o/net:t"},
		{".sig", "push signature"},
		{".att", "push attestation"},
	} {
		t.Run("network "+c.sub, func(t *testing.T) {
			ref := host + "/o/net:t"
			_, err := Publish(Target{Ref: ref, Remote: failOn(c.sub)}, pf, pred, key)
			want := strings.Replace(c.want, "HOST/o/net:t", ref, 1)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("want %q, got %v", want, err)
			}
		})
	}
}

func TestEnvelopeRefusals(t *testing.T) {
	kp, _ := testKey(t)
	ok := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	if _, err := Envelope(kp, "r", ok, map[string]any{"a": 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := Envelope(kp, "r", v1.Hash{Algorithm: "sha512", Hex: strings.Repeat("a", 128)}, nil); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Errorf("sha512 subject: %v", err)
	}
	if _, err := Envelope(kp, "r", ok, map[string]any{"x": make(chan int)}); err == nil {
		t.Error("an unserialisable predicate was signed")
	}
}
