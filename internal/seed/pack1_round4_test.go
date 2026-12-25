package seed

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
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

func TestPack1RefusesAFileBelowAFile(t *testing.T) {
	_, err := Pack1With(layer(t, []tent{
		{name: "usr/bin/a", body: "x"},
		{name: "usr/bin/a/b", body: "y"},
	}), binRule, toNowhere)
	if err == nil || !strings.Contains(err.Error(), "below the regular file") {
		t.Fatalf("err = %v", err)
	}
}
