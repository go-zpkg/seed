package seed

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// answers fails the test when the call under test crashed instead of returning:
// a file of the layer, however odd, gets a result or a refusal. Deferred.
func answers(t *testing.T) {
	if p := recover(); p != nil {
		t.Errorf("crashed instead of answering: %v", p)
	}
}

func TestRelocateText(t *testing.T) {
	const x, plain = 0o755, 0o644
	long := "#!/usr/bin/perl\n" + strings.Repeat("print 1;\n", 1000)
	cases := map[string]struct {
		rel      string
		mode     int64
		in, want string // want empty: unchanged
	}{
		"zlib.pc":     {"lib/pkgconfig/zlib.pc", plain, "prefix=/usr\nlibdir=${prefix}/lib\n", "prefix=${pcfiledir}/../..\nlibdir=${prefix}/lib\n"},
		"share .pc":   {"share/pkgconfig/x.pc", plain, "prefix=/usr", "prefix=${pcfiledir}/../.."},
		"liblzma.pc":  {"lib/pkgconfig/liblzma.pc", plain, "prefix=/usr\nlibdir=/usr/lib\nincludedir=/usr/include\n", "prefix=${pcfiledir}/../..\nlibdir=${pcfiledir}/../../lib\nincludedir=${pcfiledir}/../../include\n"},
		".pc flags":   {"lib/pkgconfig/x.pc", plain, "Libs: -L/usr/lib -I/usr/include /usr\r\n", "Libs: -L${pcfiledir}/../../lib -I${pcfiledir}/../../include ${pcfiledir}/../..\r\n"},
		".pc others":  {"lib/pkgconfig/x.pc", plain, "a=/usrlocal\nb=/opt/usr/lib\nc=x/usr\n", ""},
		".pc deeper":  {"lib/a/pkgconfig/x.pc", plain, "prefix=/usr\n", ""},
		"not a .pc":   {"lib/pkgconfig/README", plain, "prefix=/usr\n", ""},
		"perl":        {"bin/a", x, "#!/usr/bin/perl\nx", "#!/usr/bin/env perl\nx"},
		"perl, space": {"bin/a", x, "#! /usr/bin/perl\nx", "#!/usr/bin/env perl\nx"},
		"python":      {"bin/a", x, "#!/usr/bin/python3.11\n", "#!/usr/bin/env python3.11\n"},
		"bash":        {"bin/a", x, "#!/bin/bash\n", "#!/usr/bin/env bash\n"},
		"no newline":  {"bin/a", x, "#!/bin/bash", "#!/usr/bin/env bash"},
		"long script": {"bin/a", x, long, "#!/usr/bin/env perl" + long[len("#!/usr/bin/perl"):]},
		"sh":          {"bin/a", x, "#!/bin/sh\nx", ""},
		"sh -":        {"bin/a", x, "#!/bin/sh -\nx", ""},
		"env":         {"bin/a", x, "#!/usr/bin/env python3\nx", ""},
		"blank":       {"bin/a", x, "#!\nx", ""},
		"relative":    {"bin/a", x, "#!perl\nx", ""},
		"elf":         {"bin/a", x, "\x7fELF" + strings.Repeat("\x00", 1000), ""},
		"short":       {"bin/a", x, "#", ""},
		"empty":       {"bin/a", x, "", ""},
		"not run":     {"share/a", plain, "#!/usr/bin/perl\nx", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			defer answers(t)
			want := c.want
			if want == "" {
				want = c.in
			}
			r, size, changed, err := relocateText(c.rel, c.mode, int64(len(c.in)), strings.NewReader(c.in))
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("got  %q\nwant %q", got, want)
			}
			if size != int64(len(want)) {
				t.Errorf("size = %d, the body has %d bytes", size, len(want))
			}
			if changed != (c.want != "") {
				t.Errorf("changed = %v", changed)
			}
		})
	}
}

func TestRelocateTextRefusals(t *testing.T) {
	cases := map[string]struct {
		rel, in string
		size    int64 // 0: that of in
		want    string
	}{
		"arguments":      {"bin/a", "#!/usr/bin/perl -w\n", 0, "with arguments"},
		"env option":     {"bin/a", "#!/x/-Ssh\\_-c\\_id\n", 0, "env would not run"},
		"env -i":         {"bin/a", "#!/x/-i\n", 0, "env would not run"},
		"env variable":   {"bin/a", "#!/x/A=b\n", 0, "env would not run"},
		"env root":       {"bin/a", "#!/\n", 0, "env would not run"},
		"env dots":       {"bin/a", "#!/a/..\n", 0, "env would not run"},
		"endless line":   {"bin/a", "#!/" + strings.Repeat("a", maxShebang), 0, "longer than 256"},
		"huge .pc":       {"lib/pkgconfig/a.pc", strings.Repeat("a", maxPkgConfig+1), 0, "more than 65536"},
		"cut .pc":        {"lib/pkgconfig/a.pc", "prefix", 7, "unexpected EOF"},
		"cut executable": {"bin/a", "#!", 3, "unexpected EOF"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			defer answers(t)
			size := c.size
			if size == 0 {
				size = int64(len(c.in))
			}
			_, _, _, err := relocateText(c.rel, 0o755, size, strings.NewReader(c.in))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
			// Pack1 passes the refusal on, naming the file.
			if c.size == 0 {
				_, err := Pack1(layer(t, []tent{{name: "usr/" + c.rel, body: c.in}}),
					[]Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"bin", "lib"}}}, t.TempDir())
				if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), c.rel) {
					t.Errorf("Pack1: err = %v", err)
				}
			}
		})
	}
	// The bounds themselves are accepted.
	if _, _, _, err := relocateText("lib/pkgconfig/a.pc", 0, maxPkgConfig, strings.NewReader(strings.Repeat("a", maxPkgConfig))); err != nil {
		t.Errorf("a .pc of the maximum size: %v", err)
	}
	line := "#!/" + strings.Repeat("a", maxShebang-3)
	if _, _, _, err := relocateText("bin/a", 0o755, maxShebang, strings.NewReader(line)); err != nil {
		t.Errorf("a first line of the maximum size: %v", err)
	}
}

// The rewritten files are the ones listed, and their new size is in the header.
func TestPack1RelocatesText(t *testing.T) {
	out := t.TempDir()
	rep, err := Pack1(layer(t, []tent{
		{name: "usr/lib/pkgconfig/z.pc", body: "prefix=/usr\n"},
		{name: "usr/bin/s", body: "#!/usr/bin/perl\nx"},
		{name: "usr/bin/t", body: "#!/bin/sh\nx"},
	}), []Pack1Rule{{Project: "a.org/p", Version: "1", Prefixes: []string{"bin", "lib"}}}, out)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rep.Relocate, " "); got != "a.org/p:bin/s a.org/p:lib/pkgconfig/z.pc" {
		t.Errorf("Relocate = %q", got)
	}
	got := readPack(t, filepath.Join(out, "a.org/p/v1.tar.gz"))
	for rel, want := range map[string]string{
		"lib/pkgconfig/z.pc": "prefix=${pcfiledir}/../..\n",
		"bin/s":              "#!/usr/bin/env perl\nx",
		"bin/t":              "#!/bin/sh\nx",
	} {
		if got[rel] != want {
			t.Errorf("%s = %q, want %q", rel, got[rel], want)
		}
	}
}

// Only the fields a pack promises are carried over from the layer.
func TestPack1HeaderIsBuiltFromNothing(t *testing.T) {
	var b strings.Builder
	tw := tar.NewWriter(&b)
	when := time.Unix(1700000000, 0)
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg, Name: "usr/bin/a", Linkname: "elsewhere", Mode: 0o755,
		Uid: 7, Gid: 8, Uname: "u", Gname: "g", ModTime: when, AccessTime: when, ChangeTime: when,
		Devmajor: 3, Devminor: 4, Format: tar.FormatPAX,
	}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := Pack1(strings.NewReader(b.String()), []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"bin"}}}, out); err != nil {
		t.Fatal(err)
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
	h, err := tar.NewReader(gz).Next()
	if err != nil {
		t.Fatal(err)
	}
	if h.Name != "p/v1/bin/a" || h.Mode != 0o755 || !h.ModTime.Equal(when) {
		t.Errorf("name %q mode %o date %v", h.Name, h.Mode, h.ModTime)
	}
	if h.Linkname != "" || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" ||
		h.Devmajor != 0 || h.Devminor != 0 || !h.AccessTime.IsZero() || !h.ChangeTime.IsZero() {
		t.Errorf("the layer's own fields reached the pack: %+v", h)
	}
}

func TestSeed1RulesDropLibtoolArchives(t *testing.T) {
	for rel, want := range map[string]bool{
		"lib/libstdc++.la":                   false,
		"lib/libcc1.la":                      false,
		"lib/liblzma.la":                     false,
		"lib/texi2any/XSParagraph.la":        true,
		"lib/gcc/x/1/plugin/libcc1plugin.la": true,
	} {
		if kept := !dropped(Seed1Rules, rel); kept != want {
			t.Errorf("%s: kept = %v, want %v", rel, kept, want)
		}
	}
}

func TestListPacksRefusesASymlink(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(secret, []byte("other bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, link := range []string{"v2.tar.gz", "v1.tar.gz.recipe"} {
		dir := filepath.Join(t.TempDir(), "packs")
		if err := os.MkdirAll(filepath.Join(dir, "p"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "p", "v1.tar.gz"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(dir, "p", link)); err != nil {
			t.Skip(err)
		}
		if _, err := ListPacks(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: err = %v", link, err)
		}
	}
}
