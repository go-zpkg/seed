package seed

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sum = "0000000000000000000000000000000000000000000000000000000000000001"

func TestParseLine(t *testing.T) {
	ok := []struct {
		line string
		want Entry
	}{
		{"f https://x/a/b.tar.gz " + sum, Entry{"file", "https://x/a/b.tar.gz", sum, "b.tar.gz"}},
		{"file https://x/a " + sum + " renamed.tgz", Entry{"file", "https://x/a", sum, "renamed.tgz"}},
		{"g repo~v1 https://x/r-1.tar.gz " + sum, Entry{"git", "repo~v1", sum, "r-1.tar.gz"}},
		{"git repo~v1 _ " + sum + " out.tar", Entry{"git", "repo~v1", sum, "out.tar"}},
	}
	for _, c := range ok {
		got, found, err := ParseLine(c.line)
		if err != nil || !found || got != c.want {
			t.Errorf("%q: got %+v %v %v", c.line, got, found, err)
		}
	}
	if _, found, err := ParseLine("   "); found || err != nil {
		t.Errorf("blank line: %v %v", found, err)
	}
	bad := []string{
		"x https://x/a " + sum,
		"f https://x/a",
		"f https://x/a " + strings.Repeat("A", 64),
		"f https://x/a abc",
		"f https://x/a " + sum + " ../evil",
		"f https://x/a " + sum + " a/b",
		"f https://x/a " + sum + " -rf",
		"f https://x/.. " + sum,
		"g repo~v1 _ " + sum,
		"f https://x/a " + sum + " n extra",
		"f " + strings.Repeat("a", maxLine) + " " + sum,
	}
	for _, l := range bad {
		if _, _, err := ParseLine(l); err == nil {
			t.Errorf("%q: accepted", l)
		}
	}
}

func TestParseSources(t *testing.T) {
	es, err := ParseSources(strings.NewReader("f u/a " + sum + "\n\nf u/b " + sum + "\n"))
	if err != nil || len(es) != 2 {
		t.Fatalf("%v %v", es, err)
	}
	if _, err := ParseSources(strings.NewReader("f u/a " + sum + "\nbogus\n")); err == nil {
		t.Error("bad second line accepted")
	}
}

func hexOf(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func TestReadStepsAndMirror(t *testing.T) {
	lb := t.TempDir()
	mk := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mirror := t.TempDir()
	mk(filepath.Join(mirror, "a.tar"), "AAA")
	mk(filepath.Join(mirror, "b.tar"), "BBB")
	mk(filepath.Join(lb, "steps/s1/sources"), "f http://x/a.tar "+hexOf([]byte("AAA"))+"\n")
	mk(filepath.Join(lb, "steps/s2/sources"), "f http://y/a.tar "+hexOf([]byte("AAA"))+"\nf http://x/b.tar "+hexOf([]byte("BBB"))+"\n")
	want, err := ReadSteps(lb)
	if err != nil || len(want) != 2 {
		t.Fatalf("%v %v", want, err)
	}
	m, err := MeasureMirror(mirror)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyMirror(m, want); err != nil {
		t.Fatal(err)
	}
	// The digest is sha256 of "<sha>  <name>\n" lines, sorted: sha256sum * | sha256sum.
	listing := hexOf([]byte("AAA")) + "  a.tar\n" + hexOf([]byte("BBB")) + "  b.tar\n"
	if m.Digest != hexOf([]byte(listing)) {
		t.Errorf("digest %s", m.Digest)
	}
	// A tampered file, a missing file and an undeclared file are each refused.
	mk(filepath.Join(mirror, "a.tar"), "EVIL")
	m2, _ := MeasureMirror(mirror)
	if VerifyMirror(m2, want) == nil {
		t.Error("tampered file accepted")
	}
	mk(filepath.Join(mirror, "a.tar"), "AAA")
	mk(filepath.Join(mirror, "extra.tar"), "X")
	m3, _ := MeasureMirror(mirror)
	if VerifyMirror(m3, want) == nil {
		t.Error("undeclared file accepted")
	}
	os.Remove(filepath.Join(mirror, "extra.tar"))
	os.Remove(filepath.Join(mirror, "b.tar"))
	m4, _ := MeasureMirror(mirror)
	if VerifyMirror(m4, want) == nil {
		t.Error("missing file accepted")
	}
	// Two steps declaring one name with different checksums conflict.
	mk(filepath.Join(lb, "steps/s3/sources"), "f http://z/a.tar "+sum+"\n")
	if _, err := ReadSteps(lb); err == nil {
		t.Error("conflicting checksums accepted")
	}
}

func TestMeasureMirrorRefusesNonRegular(t *testing.T) {
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := MeasureMirror(d); err == nil {
		t.Error("subdirectory accepted in a flat mirror")
	}
	d2 := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(d2, "l")); err != nil {
		t.Skip("no symlinks")
	}
	if _, err := MeasureMirror(d2); err == nil {
		t.Error("symlink accepted in the mirror")
	}
}

func FuzzParseLine(f *testing.F) {
	for _, s := range []string{
		"f https://x/a " + sum,
		"g repo~v1 https://x/r.tar.gz " + sum + " r.tar.gz",
		"", "f", "x y z", "f a " + sum + " ../x",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		e, found, err := ParseLine(s)
		if err != nil || !found {
			return
		}
		if validName(e.Name) != nil || validChecksum(e.Checksum) != nil {
			t.Fatalf("accepted invalid entry %+v", e)
		}
		if strings.ContainsAny(e.Name, "/\\\x00") || strings.HasPrefix(e.Name, "-") || e.Name == "." || e.Name == ".." {
			t.Fatalf("unsafe name %q", e.Name)
		}
	})
}

func FuzzParseSources(f *testing.F) {
	f.Add("f https://x/a " + sum + "\n\ng r~v h " + sum + "\n")
	f.Add("\x00\n\xff")
	f.Fuzz(func(t *testing.T, s string) {
		es, err := ParseSources(strings.NewReader(s))
		if err != nil {
			return
		}
		for _, e := range es {
			if validName(e.Name) != nil {
				t.Fatalf("unsafe name %q", e.Name)
			}
		}
	})
}
