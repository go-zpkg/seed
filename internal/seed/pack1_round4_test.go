package seed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var binRule = []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"bin"}}}

func TestPack1RefusesASymlinkWithABody(t *testing.T) {
	// tar.Writer will not emit a size on a symlink: patch the block by hand
	// (size field at 124, checksum field at 148, both octal).
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: "usr/bin/cc", Typeflag: tar.TypeSymlink, Linkname: "gcc", Mode: 0o777}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Flush(); err != nil {
		t.Fatal(err)
	}
	blk := b.Bytes()[:512]
	copy(blk[124:136], fmt.Sprintf("%011o\x00", 512))
	copy(blk[148:156], "        ")
	sum := 0
	for _, c := range blk {
		sum += int(c)
	}
	copy(blk[148:156], fmt.Sprintf("%06o\x00 ", sum))
	raw := append(append([]byte{}, blk...), make([]byte, 512+1024)...)
	_, err := Pack1With(bytes.NewReader(raw), binRule, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "declares 512 bytes of body") {
		t.Fatalf("err = %v", err)
	}
}

func TestPack1RefusesNamesLongerThanAPath(t *testing.T) {
	long := strings.Repeat("a/", maxPathBytes) + "z"
	for _, e := range []tent{
		{name: "usr/bin/" + long},
		{name: "usr/bin/x", typ: tar.TypeSymlink, link: strings.Repeat("y", maxPathBytes+1)},
		{name: "etc/" + long}, // dropped or unclaimed: the bound holds before any skip
	} {
		_, err := Pack1With(layer(t, []tent{e}), binRule, toNowhere)
		if err == nil || !strings.Contains(err.Error(), "longer than") {
			t.Errorf("%.20q: err = %v", e.name, err)
		}
	}
	// A name of exactly PATH_MAX is still repackaged.
	ok := "usr/bin/" + strings.Repeat("a", maxPathBytes-len("usr/bin/"))
	if _, err := Pack1With(layer(t, []tent{{name: ok, body: "x"}}), binRule, toNowhere); err != nil {
		t.Errorf("a name of %d bytes: %v", len(ok), err)
	}
}

func TestPack1QuotesTheNamesItReports(t *testing.T) {
	for _, e := range []tent{
		{name: "usr/bin/a\n::error title=forged::pwn", typ: tar.TypeFifo},
		{name: "usr/bin/b\n::error title=forged::pwn", typ: tar.TypeSymlink, link: "/abs"},
	} {
		_, err := Pack1With(layer(t, []tent{e}), binRule, toNowhere)
		if err == nil {
			t.Fatalf("%q was accepted", e.name)
		}
		if strings.ContainsAny(err.Error(), "\n\r") {
			t.Errorf("the error carries a raw newline: %q", err)
		}
	}
	// A name no rule owns reaches the log through the summary.
	_, err := Pack1With(layer(t, []tent{{name: "usr/bin2/a\n::error title=forged::pwn", body: "x"}}), binRule, toNowhere)
	if !errors.Is(err, ErrUnclaimed) {
		t.Fatalf("want the unclaimed refusal, got %v", err)
	}
	if strings.ContainsAny(err.Error(), "\n\r") {
		t.Errorf("the unclaimed error carries a raw newline: %q", err)
	}
}

func TestPack1RewritesOnlyGlibcLinkerScripts(t *testing.T) {
	const script = "/* GNU ld script */\nGROUP ( /usr/lib/x.so )"
	rules := []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"lib"}}}
	var es []tent
	for _, n := range []string{"libc.so", "libm.so", "libm.a", "perl5/x.pm", "libz.so"} {
		es = append(es, tent{name: "usr/lib/" + n, body: script})
	}
	rep, err := Pack1With(layer(t, es), rules, toNowhere)
	if err != nil {
		t.Fatal(err)
	}
	want := "p:lib/libc.so p:lib/libm.a p:lib/libm.so"
	if got := strings.Join(rep.Relocate, " "); got != want {
		t.Errorf("rewritten: %s, want %s", got, want)
	}
}

// bzip2's Makefile leaves absolute links in the image; they must resolve under
// whatever prefix the artifact is extracted to.
func TestRelativeLink(t *testing.T) {
	for _, c := range []struct {
		rel, link, want string
		moved           bool
	}{
		{"bin/bzcmp", "/usr/bin/bzdiff", "bzdiff", true},
		{"bin/x", "/usr/lib/y", "../lib/y", true},
		{"lib/a/b/c", "/usr/lib/a/d", "../d", true},
		{"lib/a/b", "/usr/lib/ab", "../ab", true},
		{"x", "/usr/bin/y", "bin/y", true},
		{"bin/x", "/usr/bin", "../bin", true},
		{"bin/x", "/usr/", "/usr/", false},
		{"bin/x", "/usr/bin/../../etc/y", "/usr/bin/../../etc/y", false},
		{"bin/x", "/etc/y", "/etc/y", false},
		{"bin/x", "y", "y", false},
	} {
		if got, moved := relativeLink(c.rel, c.link); got != c.want || moved != c.moved {
			t.Errorf("%s -> %s: %q, %v; want %q, %v", c.rel, c.link, got, moved, c.want, c.moved)
		}
	}
}

func TestPack1MakesAbsoluteLinksRelative(t *testing.T) {
	out := t.TempDir()
	rep, err := Pack1(layer(t, []tent{
		{name: "usr/bin/bzdiff", body: "x"},
		{name: "usr/bin/bzcmp", link: "/usr/bin/bzdiff", typ: tar.TypeSymlink},
	}), []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"bin"}}}, out)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rep.Relocate, " "); got != "p:bin/bzcmp" {
		t.Errorf("Relocate = %q", got)
	}
	f, err := os.Open(filepath.Join(out, "p", "v1.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]string{}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		links[inPack(t, f.Name(), h.Name)] = h.Linkname
	}
	if links["bin/bzcmp"] != "bzdiff" {
		t.Errorf("packed links = %v", links)
	}
}

func TestPack1RefusesAFileBelowAFile(t *testing.T) {
	_, err := Pack1With(layer(t, []tent{
		{name: "usr/bin/a", body: "x"},
		{name: "usr/bin/a/b", body: "y"},
	}), binRule, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "below the regular file") {
		t.Fatalf("err = %v", err)
	}
}
