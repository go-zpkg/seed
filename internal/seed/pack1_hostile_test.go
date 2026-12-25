package seed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPack1RefusesEntriesBelowASymlink(t *testing.T) {
	rules := []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"lib"}}}
	for name, es := range map[string][]tent{
		"after":  {{name: "usr/lib/a", typ: tar.TypeSymlink, link: ".."}, {name: "usr/lib/a/evil", body: "x"}},
		"before": {{name: "usr/lib/a/evil", body: "x"}, {name: "usr/lib/a", typ: tar.TypeSymlink, link: ".."}},
		"deep":   {{name: "usr/lib/a", typ: tar.TypeSymlink, link: ".."}, {name: "usr/lib/a/b/c/evil", body: "x"}},
	} {
		if _, err := Pack1With(layer(t, es), rules, toNowhere); err == nil || !strings.Contains(err.Error(), "below the symlink") {
			t.Errorf("%s: err = %v, want the below-a-symlink refusal", name, err)
		}
	}
	ok := []tent{{name: "usr/lib/a", typ: tar.TypeSymlink, link: "b"}, {name: "usr/lib/b", body: "x"}}
	if _, err := Pack1With(layer(t, ok), rules, toNowhere); err != nil {
		t.Errorf("siblings of a symlink are fine: %v", err)
	}
}

func TestPack1RefusesDotDotAfterAName(t *testing.T) {
	rules := []Pack1Rule{{Project: "p", Version: "1", Prefixes: []string{"lib/perl5"}}}
	for _, link := range []string{"x/../../..", "x/..", "./x/..", "a/b/../..", "s/./../x", "./..", "../s/./../x"} {
		_, err := Pack1With(layer(t, []tent{{name: "usr/lib/perl5/y", typ: tar.TypeSymlink, link: link}}), rules, toNowhere)
		if err == nil || !strings.Contains(err.Error(), "after a name") {
			t.Errorf("link %q: err = %v", link, err)
		}
	}
	for _, link := range []string{"../x", "../../lib/x", "./x", "x/y"} {
		if _, err := Pack1With(layer(t, []tent{{name: "usr/lib/perl5/y", typ: tar.TypeSymlink, link: link}}), rules, toNowhere); err != nil {
			t.Errorf("link %q must be accepted: %v", link, err)
		}
	}
}

func TestPack1DropsExtendedAttributes(t *testing.T) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	err := tw.WriteHeader(&tar.Header{
		Name: "usr/bin/gcc", Typeflag: tar.TypeReg, Mode: 0o755, Size: 3, Format: tar.FormatPAX,
		PAXRecords: map[string]string{"SCHILY.xattr.security.capability": "cap", "comment": "c"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("elf")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if _, err := Pack1Staged(bytes.NewReader(b.Bytes()), oneRule, out, nil); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(out, "gnu.org/gcc", "v1.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
		for k := range h.PAXRecords {
			if strings.HasPrefix(k, "SCHILY.xattr.") {
				t.Errorf("%s carries the extended attribute %s", h.Name, k)
			}
		}
		if len(h.Xattrs) != 0 { //nolint:staticcheck // reading the deprecated field is the point
			t.Errorf("%s carries Xattrs %v", h.Name, h.Xattrs)
		}
	}
	if n != 1 {
		t.Fatalf("want one entry in the pack, got %d", n)
	}
}

func TestPack1BoundsHoldForDroppedAndForeignEntries(t *testing.T) {
	oldE, oldN := maxTreeEntry, maxTreeNames
	defer func() { maxTreeEntry, maxTreeNames = oldE, oldN }()
	rules := append([]Pack1Rule{{Drop: true, Prefixes: []string{"share/man"}}}, oneRule...)
	maxTreeEntry = 0
	for _, name := range []string{"usr/share/man/big", "opt/big", "usr/bin/gcc"} {
		in := headersOnly(t, []tar.Header{{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}})
		if _, err := Pack1With(in, rules, toNowhere); err == nil || !strings.Contains(err.Error(), "entry limit") {
			t.Errorf("%s: err = %v, want the entry limit", name, err)
		}
	}
	maxTreeEntry = oldE
	maxTreeNames = 10
	in := headersOnly(t, []tar.Header{
		{Name: "opt/aaaaaa", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "opt/bbbbbb", Typeflag: tar.TypeReg, Mode: 0o644},
	})
	if _, err := Pack1With(in, rules, toNowhere); err == nil || !strings.Contains(err.Error(), "entry names") {
		t.Errorf("err = %v, want the names bound", err)
	}
}

func TestPack1BoundsHoldForEveryTypeAndSkippedName(t *testing.T) {
	old := maxTreeEntry
	defer func() { maxTreeEntry = old }()
	maxTreeEntry = 10
	for _, h := range []tar.Header{
		{Name: ".", Typeflag: tar.TypeReg},
		{Name: "opt/x", Typeflag: 'Z'},
		{Name: "opt/y", Typeflag: tar.TypeCont},
	} {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		h.Size = 5000
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, 5000)); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Pack1With(bytes.NewReader(b.Bytes()), oneRule, toNowhere); err == nil || !strings.Contains(err.Error(), "entry limit") {
			t.Errorf("%q type %q: err = %v, want the entry limit", h.Name, h.Typeflag, err)
		}
	}
}

func TestListPacksRefusesAHiddenLeftover(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"gnu.org/gcc/v1.tar.gz", ".pack1-123/gnu.org/gcc/v1.tar.gz"} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ListPacks(dir); err == nil || !strings.Contains(err.Error(), "hidden") {
		t.Fatalf("err = %v, want the hidden-leftover refusal", err)
	}
}
