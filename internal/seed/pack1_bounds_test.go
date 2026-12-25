package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func toNowhere(string, string) (io.WriteCloser, error) { return failWriter{}, nil }

func TestPack1RefusesEmptyRule(t *testing.T) {
	rules := []Pack1Rule{
		{Project: "gnu.org/gcc", Version: "1", Prefixes: []string{"bin"}},
		{Project: "gnu.org/glibc", Version: "2", Prefixes: []string{"include"}},
		{Drop: true, Prefixes: []string{"share/man"}}, // a Drop rule may claim nothing
	}
	rep, err := Pack1With(layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}}), rules, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "gnu.org/glibc@2") || strings.Contains(err.Error(), "gcc@1") {
		t.Fatalf("want a refusal naming only the empty rule, got %v", err)
	}
	if rep != nil {
		t.Fatalf("a refused pack must return no report, got %+v", rep)
	}
}

func TestPack1SymlinkTargets(t *testing.T) {
	rules := []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"lib"}}}
	for _, c := range []struct {
		link string
		ok   bool
	}{
		{"libc.so.6", true},
		{"../lib/libc.so.6", true},
		{"/usr/lib/libc.so.6", true}, // inside /usr: made relative
		{"/etc/passwd", false},
		{"/usr/../etc/passwd", false},
		{"../../etc/passwd", false},
		{"../..", false},
		{"", false},
	} {
		_, err := Pack1With(layer(t, []tent{{name: "usr/lib/libc.so", typ: tar.TypeSymlink, link: c.link}}), rules, toNowhere)
		if (err == nil) != c.ok {
			t.Errorf("link %q: err = %v, want ok=%v", c.link, err, c.ok)
		}
	}
}

func headersOnly(t *testing.T, hs []tar.Header) *bytes.Reader {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i := range hs {
		if hs[i].Typeflag == tar.TypeReg {
			hs[i].Size = 1
		}
		if err := tw.WriteHeader(&hs[i]); err != nil {
			t.Fatal(err)
		}
		if hs[i].Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b.Bytes())
}

func TestPack1RefusesSetuid(t *testing.T) {
	for _, mode := range []int64{0o4755, 0o2755} {
		in := headersOnly(t, []tar.Header{{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: mode}})
		if _, err := Pack1With(in, oneRule, toNowhere); err == nil || !strings.Contains(err.Error(), "setuid") {
			t.Errorf("mode %o: err = %v", mode, err)
		}
	}
	in := headersOnly(t, []tar.Header{{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o1755}})
	if _, err := Pack1With(in, oneRule, toNowhere); err != nil {
		t.Errorf("the sticky bit alone must be accepted: %v", err)
	}
}

func TestPack1RefusesDuplicateNames(t *testing.T) {
	in := headersOnly(t, []tar.Header{
		{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "./usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o755},
	})
	if _, err := Pack1With(in, oneRule, toNowhere); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Fatalf("want a duplicate refusal, got %v", err)
	}
}

func TestPack1EntryCountBound(t *testing.T) {
	old := maxTreeFiles
	maxTreeFiles = 3
	defer func() { maxTreeFiles = old }()
	mk := func(n int) *bytes.Reader {
		var hs []tar.Header
		for i := 0; i < n; i++ {
			// unclaimed paths: the bound must hold for them too, they are kept in memory
			hs = append(hs, tar.Header{Name: "opt/f" + string(rune('a'+i)), Typeflag: tar.TypeReg, Mode: 0o644})
		}
		return headersOnly(t, hs)
	}
	if _, err := Pack1With(mk(3), oneRule, toNowhere); errors.Is(err, ErrUnclaimed) == false {
		t.Fatalf("at the bound the run goes on to the table refusal, got %v", err)
	}
	if _, err := Pack1With(mk(4), oneRule, toNowhere); err == nil || !strings.Contains(err.Error(), "more than 3 entries") {
		t.Fatalf("want the entry count refusal, got %v", err)
	}
}

func TestPack1TotalBound(t *testing.T) {
	old := maxTreeTotal
	maxTreeTotal = 1
	defer func() { maxTreeTotal = old }()
	in := headersOnly(t, []tar.Header{
		{Name: "usr/bin/a", Typeflag: tar.TypeReg, Mode: 0o755},
		{Name: "usr/bin/b", Typeflag: tar.TypeReg, Mode: 0o755},
	})
	if _, err := Pack1With(in, oneRule, toNowhere); err == nil || !strings.Contains(err.Error(), "total limit") {
		t.Fatalf("want the total refusal, got %v", err)
	}
}

// zeros streams n zero bytes.
type zeros struct{ n int64 }

func (z *zeros) Read(p []byte) (int, error) {
	if z.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.n {
		p = p[:z.n]
	}
	clear(p)
	z.n -= int64(len(p))
	return len(p), nil
}

// A large entry must be streamed: the layer digest is only known at the end of
// the stream, so the memory spent before it must not grow with the entry. The
// check is the exact allocation count of the run, not a timing.
func TestPack1StreamsALargeEntry(t *testing.T) {
	const size = 96 << 20
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		err := tw.WriteHeader(&tar.Header{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o755, Size: size})
		if err == nil {
			_, err = io.Copy(tw, &zeros{n: size})
		}
		if err == nil {
			err = tw.Close()
		}
		pw.CloseWithError(err)
	}()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	rep, err := Pack1With(pr, oneRule, toNowhere)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Bytes["gnu.org/gcc@1"] != size {
		t.Fatalf("Bytes = %v", rep.Bytes)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > size/4 {
		t.Fatalf("a %d byte entry allocated %d bytes: it was buffered, not streamed", int64(size), got)
	}
}

// A declared size past the limits is refused before one body byte is read.
func TestPack1RefusesBeforeReadingABomb(t *testing.T) {
	old := maxTreeTotal
	maxTreeTotal = 1 << 20
	defer func() { maxTreeTotal = old }()
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		_ = tw.WriteHeader(&tar.Header{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o755, Size: 1 << 40})
		_ = tw.Flush()
		pw.CloseWithError(errors.New("the reader consumed the bomb's body"))
	}()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := Pack1With(pr, oneRule, toNowhere)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("want a limit refusal, got %v", err)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
		t.Fatalf("a refused entry allocated %d bytes", got)
	}
}

func FuzzPack1(f *testing.F) {
	f.Add([]byte{})
	f.Add(bytes.Repeat([]byte{0xff}, 1024))
	var seeds bytes.Buffer
	tw := tar.NewWriter(&seeds)
	_ = tw.WriteHeader(&tar.Header{Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o755, Size: 3})
	_, _ = tw.Write([]byte("elf"))
	_ = tw.WriteHeader(&tar.Header{Name: "usr/lib/libc.so", Typeflag: tar.TypeReg, Mode: 0o644, Size: 40})
	_, _ = tw.Write([]byte("/* GNU ld script */ GROUP ( /usr/lib/a.so )"[:40]))
	_ = tw.WriteHeader(&tar.Header{Name: "usr/bin/cc", Typeflag: tar.TypeSymlink, Linkname: "gcc"})
	_ = tw.Close()
	f.Add(seeds.Bytes())
	rules := []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"bin", "lib"}}}
	f.Fuzz(func(t *testing.T, b []byte) {
		// no input may panic, hang or allocate its declared size
		_, _ = Pack1With(bytes.NewReader(b), rules, toNowhere)
	})
}

func stageEntries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

func TestPack1StagedLeavesNothingOnRefusal(t *testing.T) {
	good := []tent{{name: "usr/bin/gcc", body: "elf"}}
	cases := map[string]struct {
		in     func() io.Reader
		finish func() error
		want   string
	}{
		"unclaimed": {func() io.Reader { return layer(t, append(good, tent{name: "opt/x", body: "x"})) }, nil, "no rule owns"},
		"digest":    {func() io.Reader { return layer(t, good) }, func() error { return errors.New("layer digest mismatch") }, "digest mismatch"},
		"corrupt":   {func() io.Reader { return bytes.NewReader(bytes.Repeat([]byte{0xff}, 1024)) }, nil, "tar:"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			rep, err := Pack1Staged(c.in(), oneRule, out, c.finish)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			if name == "unclaimed" && (rep == nil || len(rep.Unclaimed) != 1) {
				t.Errorf("the unclaimed paths must still be reported: %+v", rep)
			}
			if left := stageEntries(t, out); len(left) != 0 {
				t.Fatalf("a refused run left %v in --out", left)
			}
		})
	}
}

func TestPack1StagedLandsOnSuccess(t *testing.T) {
	out := t.TempDir()
	finished := false
	rep, err := Pack1Staged(layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}}), oneRule, out, func() error { finished = true; return nil })
	if err != nil || !finished || rep == nil {
		t.Fatalf("rep=%v err=%v finished=%v", rep, err, finished)
	}
	if got := readPack(t, filepath.Join(out, "gnu.org/gcc/v1.tar.gz")); got["bin/gcc"] != "elf" {
		t.Fatalf("pack = %v", got)
	}
	if names := stageEntries(t, out); len(names) != 1 || names[0] != "gnu.org" {
		t.Fatalf("the staging directory must be gone, --out holds %v", names)
	}
}

func TestPack1StagedKeepsWhatIsThere(t *testing.T) {
	out := t.TempDir()
	dst := filepath.Join(out, "gnu.org/gcc/v1.tar.gz")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Pack1Staged(layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}}), oneRule, out, nil)
	if err == nil || !strings.Contains(err.Error(), "is not empty") {
		t.Fatalf("want a refusal of a non-empty --out, got %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "old" {
		t.Fatalf("the existing file was changed: %q", b)
	}
	if names := stageEntries(t, out); len(names) != 1 {
		t.Fatalf("nothing may be added to a refused --out, it holds %v", names)
	}
}

// promote alone (a file appearing in --out between the emptiness check and the
// move) still refuses to replace what is there.
func TestPromoteNeverReplaces(t *testing.T) {
	stage, out := t.TempDir(), t.TempDir()
	for _, root := range []string{stage, out} {
		if err := os.MkdirAll(filepath.Join(root, "gnu.org/gcc"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(stage, "gnu.org/gcc/v1.tar.gz"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(out, "gnu.org/gcc/v1.tar.gz")
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := promote(stage, out); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("want a refusal to overwrite, got %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "old" {
		t.Fatalf("the existing file was changed: %q", b)
	}
}

func TestPack1StagedOutDirUnderAFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Pack1Staged(layer(t, []tent{{name: "usr/bin/gcc", body: "elf"}}), oneRule, filepath.Join(f, "sub"), nil); err == nil {
		t.Fatal("an output directory under a regular file must be refused")
	}
}
