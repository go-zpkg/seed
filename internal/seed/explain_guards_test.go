package seed

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

var guardOpts = ExplainOpts{OldPrefix: "/seed1/", NewPrefix: "/rebuild/"}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("stream failed") }

// secOffset returns the offset of section header i of an ELF64 file.
func secHdr(b []byte, i int) int {
	return int(binary.LittleEndian.Uint64(b[40:])) + 64*i
}

func TestExplainDiffOpenFailures(t *testing.T) {
	noPanic(t, "fingerprintTar open", func() {
		bad := func() (io.ReadCloser, error) { return nil, errors.New("open failed") }
		if _, err := fingerprintTar(bad, map[string]bool{}, guardOpts); err == nil || err.Error() != "open failed" {
			t.Errorf("open failure: %v", err)
		}
	})
	a := tarOf(t, tarFile{"f", []byte("x")})
	b := tarOf(t, tarFile{"f", []byte("y")})
	la, _ := ListTar(bytes.NewReader(a))
	lb, _ := ListTar(bytes.NewReader(b))
	good := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(a)), nil }
	bad := func() (io.ReadCloser, error) { return nil, errors.New("open failed") }
	noPanic(t, "first stream", func() {
		if _, err := ExplainDiff(la, lb, bad, good, guardOpts); err == nil {
			t.Error("first stream that cannot be opened was accepted")
		}
	})
	noPanic(t, "second stream", func() {
		if _, err := ExplainDiff(la, lb, good, bad, guardOpts); err == nil {
			t.Error("second stream that cannot be opened was accepted")
		}
	})
}

func TestFingerprintTarStreamFailures(t *testing.T) {
	want := map[string]bool{"f": true}
	one := tarOf(t, tarFile{"f", bytes.Repeat([]byte("z"), 2000)})
	for name, c := range map[string]struct {
		stream []byte
		msg    string
	}{
		"not a tar":      {bytes.Repeat([]byte("x"), 1024), "tar: "},
		"truncated body": {one[:512+100], "tar f: "},
	} {
		open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(c.stream)), nil }
		noPanic(t, name, func() {
			if _, err := fingerprintTar(open, want, guardOpts); err == nil || !strings.HasPrefix(err.Error(), c.msg) {
				t.Errorf("%s: err = %v, want prefix %q", name, err, c.msg)
			}
		})
	}
	// A stream that fails after the archive's end: its digest check lives there.
	open := func() (io.ReadCloser, error) {
		return io.NopCloser(io.MultiReader(bytes.NewReader(one), errReader{})), nil
	}
	if _, err := fingerprintTar(open, want, guardOpts); err == nil || !strings.Contains(err.Error(), "stream failed") {
		t.Errorf("error after the end of the archive: %v", err)
	}
}

func TestFingerprintELFCorrupt(t *testing.T) {
	dwarfELF := func(mut func(ab, in, st, ln []byte) []byte) []byte {
		ab, in, st, ln := debugSections(elfSpec{dir: "/seed1/", text: "code"})
		ln = mut(ab, in, st, ln)
		return buildELF([]sect{
			{".text", 1, 6, []byte("code")},
			{".debug_abbrev", 1, 0, ab}, {".debug_info", 1, 0, in},
			{".debug_str", 1, 0x30, st}, {".debug_line", 1, 0, ln}})
	}
	_ = dwarfELF
	cases := map[string]struct {
		data []byte
		want string
	}{}
	{
		b := buildSpec(elfSpec{dir: "/seed1/", text: "code"})
		binary.LittleEndian.PutUint64(b[secHdr(b, 1)+32:], 1<<20) // .text claims more than the file holds
		cases["section data"] = struct {
			data []byte
			want string
		}{b, "section .text"}
	}
	for name, mut := range map[string]func(ab, in, st, ln []byte) []byte{
		"unit version": func(ab, in, st, ln []byte) []byte { in[4] = 99; return ln },
		"abbrev code":  func(ab, in, st, ln []byte) []byte { in[11] = 9; return ln },
		"line version": func(ab, in, st, ln []byte) []byte { ln[4] = 99; return ln },
		"line program": func(ab, in, st, ln []byte) []byte { copy(ln[len(ln)-4:], []byte{2, 0x80, 0x80, 0x80}); return ln },
	} {
		cases[name] = struct {
			data []byte
			want string
		}{dwarfELF(mut), "dwarf"}
	}
	// A debug section whose compression header is invalid: f.DWARF() itself fails.
	{
		ab, in, st, ln := debugSections(elfSpec{dir: "/seed1/", text: "code"})
		_ = in
		cases["compressed section"] = struct {
			data []byte
			want string
		}{buildELF([]sect{
			{".text", 1, 6, []byte("code")},
			{".debug_abbrev", 1, 0, ab}, {".debug_info", 1, 0x800, make([]byte, 24)},
			{".debug_str", 1, 0x30, st}, {".debug_line", 1, 0, ln}}), "decoding dwarf section info"}
	}
	cases["not an ELF"] = struct {
		data []byte
		want string
	}{append([]byte("\x7fELF"), make([]byte, 8)...), "ELF"}
	for name, c := range cases {
		noPanic(t, name, func() {
			fp := fingerprintFile(c.data, guardOpts)
			if fp.err == nil || !strings.Contains(fp.err.Error(), c.want) || strings.Contains(fp.err.Error(), "more than") {
				t.Errorf("%s: err = %v, want one naming %q", name, fp.err, c.want)
			}
		})
	}
}

func TestBuildIDPartUnreadableAndMalformed(t *testing.T) {
	note := func(namesz uint32, body []byte) []byte {
		n := append(le32(namesz), le32(20)...)
		n = append(n, le32(3)...)
		return append(n, body...)
	}
	id := append([]byte("GNU\x00"), make([]byte, 20)...)
	fileWith := func(data []byte) []byte {
		return buildELF([]sect{{".text", 1, 6, []byte("c")}, {".note.gnu.build-id", 7, 2, data}})
	}
	part := func(b []byte) (got string) {
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("buildIDPart panicked: %v", p)
				got = "panic"
			}
		}()
		fp := fingerprintFile(b, guardOpts)
		if fp.err != nil {
			t.Fatalf("unexpected error: %v", fp.err)
		}
		return fp.parts["build-id"]
	}
	if got := part(fileWith(note(4, id))); !strings.Contains(got, "UNVERIFIED") {
		t.Errorf("well-formed but unproven id: %q", got)
	}
	if got := part(fileWith([]byte{1, 2, 3, 4})); got != "unreadable" {
		t.Errorf("a note shorter than its header: %q", got)
	}
	if got := part(fileWith(note(100, id))); !strings.HasPrefix(got, "malformed:") {
		t.Errorf("a name longer than the note: %q", got)
	}
	// The section header lies about where, or how much, the file holds.
	for name, patch := range map[string]func(b []byte, h int){
		"size past the end":   func(b []byte, h int) { binary.LittleEndian.PutUint64(b[h+32:], 1<<20) },
		"offset past the end": func(b []byte, h int) { binary.LittleEndian.PutUint64(b[h+24:], 1<<20) },
	} {
		b := fileWith(note(4, id))
		patch(b, secHdr(b, 2))
		if got := part(b); got != "unreadable" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestExplainSecondTreeStillEmbedsPrefix(t *testing.T) {
	a := tarOf(t, tarFile{"f.o", buildSpec(elfSpec{dir: "/seed1/", text: "code", extra: "aa"})})
	b := tarOf(t, tarFile{"f.o", buildSpec(elfSpec{dir: "/seed1/", text: "code", extra: "bb"})})
	ex, err := explainTars(t, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Unexplained) != 1 || !strings.Contains(ex.Unexplained[0].Reason, "still embeds") {
		t.Errorf("%+v", ex)
	}
}
