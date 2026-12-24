package seed

import (
	"archive/tar"
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

// elfSpec describes the synthetic ET_REL object the tests build: a .text, a DWARF
// 4 compilation unit whose name, compilation directory (a .debug_str string) and
// include directory (a .debug_line string) are under dir, and optionally a
// build-id.
type elfSpec struct {
	dir     string // the path prefix embedded in the debug information
	text    string
	buildID string // "" none, "sha1" derived from the file, else the 20 raw bytes
	noDebug bool
	extra   string // an unreferenced string of the pool
}

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

func debugSections(s elfSpec) (abbrev, info, str, line []byte) {
	abbrev = []byte{1, 0x11, 0, 0x03, 0x08, 0x1b, 0x0e, 0x10, 0x17, 0, 0, 0}
	str = []byte("\x00" + s.dir + "src\x00" + s.extra)
	var body []byte
	body = append(body, 1)
	body = append(body, "x.c\x00"...)
	body = append(body, le32(1)...) // comp_dir: .debug_str offset 1
	body = append(body, le32(0)...) // stmt_list
	info = append(le32(uint32(2+4+1+len(body))), 4, 0)
	info = append(info, le32(0)...)
	info = append(info, 8)
	info = append(info, body...)
	hdr := []byte{1, 1, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1}
	hdr = append(hdr, (s.dir + "d\x00")...)
	hdr = append(hdr, 0)
	hdr = append(hdr, "a.c\x00"...)
	hdr = append(hdr, 1, 0, 0, 0)
	prog := []byte{1, 0, 1, 1} // one row (DW_LNS_copy), then the end of the sequence
	line = append(le32(uint32(2+4+len(hdr)+len(prog))), 4, 0)
	line = append(line, le32(uint32(len(hdr)))...)
	line = append(line, hdr...)
	line = append(line, prog...)
	return
}

type sect struct {
	name  string
	typ   uint32
	flags uint64
	data  []byte
}

// buildELF writes a little-endian ELF64 relocatable file with the sections.
func buildELF(secs []sect) []byte {
	shstr := []byte{0}
	nameOff := map[string]uint32{}
	for _, s := range secs {
		nameOff[s.name] = uint32(len(shstr))
		shstr = append(shstr, s.name...)
		shstr = append(shstr, 0)
	}
	nameOff[".shstrtab"] = uint32(len(shstr))
	shstr = append(shstr, ".shstrtab\x00"...)
	all := append([]sect{{}}, secs...)
	all = append(all, sect{".shstrtab", 3, 0, shstr})

	out := make([]byte, 64)
	offs := make([]uint64, len(all))
	for i, s := range all {
		if i == 0 {
			continue
		}
		offs[i] = uint64(len(out))
		out = append(out, s.data...)
	}
	for len(out)%8 != 0 {
		out = append(out, 0)
	}
	shoff := uint64(len(out))
	for i, s := range all {
		h := make([]byte, 64)
		if i > 0 {
			binary.LittleEndian.PutUint32(h[0:], nameOff[s.name])
			binary.LittleEndian.PutUint32(h[4:], s.typ)
			binary.LittleEndian.PutUint64(h[8:], s.flags)
			binary.LittleEndian.PutUint64(h[24:], offs[i])
			binary.LittleEndian.PutUint64(h[32:], uint64(len(s.data)))
			binary.LittleEndian.PutUint64(h[48:], 1)
		}
		out = append(out, h...)
	}
	copy(out, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint16(out[16:], 1)  // ET_REL
	binary.LittleEndian.PutUint16(out[18:], 62) // x86-64
	binary.LittleEndian.PutUint32(out[20:], 1)
	binary.LittleEndian.PutUint64(out[40:], shoff)
	binary.LittleEndian.PutUint16(out[52:], 64)
	binary.LittleEndian.PutUint16(out[58:], 64)
	binary.LittleEndian.PutUint16(out[60:], uint16(len(all)))
	binary.LittleEndian.PutUint16(out[62:], uint16(len(all)-1))
	return out
}

func buildSpec(s elfSpec) []byte {
	secs := []sect{{".text", 1, 6, []byte(s.text)}}
	if s.buildID != "" {
		id := make([]byte, 20)
		if s.buildID != "sha1" {
			copy(id, s.buildID)
		}
		note := append(le32(4), le32(20)...)
		note = append(note, le32(3)...)
		note = append(note, "GNU\x00"...)
		secs = append(secs, sect{".note.gnu.build-id", 7, 2, append(note, id...)})
	}
	if !s.noDebug {
		ab, in, st, ln := debugSections(s)
		secs = append(secs,
			sect{".debug_abbrev", 1, 0, ab}, sect{".debug_info", 1, 0, in},
			sect{".debug_str", 1, 0x30, st}, sect{".debug_line", 1, 0, ln})
	}
	b := buildELF(secs)
	if s.buildID == "sha1" {
		// The id is the sha1 of the file with the id zeroed, as GNU ld writes it.
		sum := sha1.Sum(b)
		i := bytes.Index(b, []byte("GNU\x00")) + 4
		copy(b[i:], sum[:])
	}
	return b
}

type tarFile struct {
	name string
	data []byte
}

func tarOf(t *testing.T, files ...tarFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write(f.data)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func explainTars(t *testing.T, a, b []byte) (*Explanation, error) {
	t.Helper()
	la, err := ListTar(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	lb, err := ListTar(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	open := func(x []byte) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(x)), nil }
	}
	return ExplainDiff(la, lb, open(a), open(b), ExplainOpts{OldPrefix: "/seed1/", NewPrefix: "/rebuild/"})
}

func TestExplainDiff(t *testing.T) {
	const old, new = "/seed1/", "/rebuild/"
	cases := []struct {
		name         string
		a, b         elfSpec
		ta, tb       string // text files, when set
		class        string // expected class, "" = unexplained
		reasonSubstr string
	}{
		{"debug paths", elfSpec{dir: old, text: "code"}, elfSpec{dir: new, text: "code"}, "", "", ClassELFDebugPaths, ""},
		{"debug paths and derived build-id", elfSpec{dir: old, text: "code", buildID: "sha1"}, elfSpec{dir: new, text: "code", buildID: "sha1"}, "", "", ClassELFDebugPaths, ""},
		{"code differs", elfSpec{dir: old, text: "code"}, elfSpec{dir: new, text: "c0de"}, "", "", "", "section 1 .text"},
		{"differs with no prefix at all", elfSpec{dir: "/x/", text: "code", extra: "zz"}, elfSpec{dir: "/x/", text: "code", extra: "yy"}, "", "", "", "never embeds the old prefix"},
		{"different paths, no old prefix", elfSpec{dir: "/x/", text: "code"}, elfSpec{dir: "/y/", text: "code"}, "", "", "", "differs"},
		{"second tree embeds the prefix deeper", elfSpec{dir: old, text: "code"}, elfSpec{dir: "/rebuild/seed1/", text: "code"}, "", "", "", "differs"},
		{"free build-id", elfSpec{dir: old, text: "code", buildID: "aaa"}, elfSpec{dir: new, text: "code", buildID: "bbb"}, "", "", "", "build-id"},
		{"debug on one side only", elfSpec{dir: old, text: "code"}, elfSpec{text: "code", noDebug: true}, "", "", "", "section table"},
		{"la argument", elfSpec{}, elfSpec{}, "dependency_libs=' -lm -L/seed1/build/x'\nlast=1\n", "dependency_libs=' -lm'\nlast=1\n", ClassTextPathArgs, ""},
		{"la argument keeps the quote", elfSpec{}, elfSpec{}, "dependency_libs='-L/seed1/build/x'\n", "dependency_libs=''\n", "", "differs"},
		{"text differs elsewhere", elfSpec{}, elfSpec{}, "a -L/seed1/x\nb\n", "a\nc\n", "", "differs"},
		{"text no prefix", elfSpec{}, elfSpec{}, "a\n", "b\n", "", "differs"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var fa, fb tarFile
			if c.ta != "" || c.tb != "" {
				fa, fb = tarFile{"f", []byte(c.ta)}, tarFile{"f", []byte(c.tb)}
			} else {
				fa, fb = tarFile{"f", buildSpec(c.a)}, tarFile{"f", buildSpec(c.b)}
			}
			ex, err := explainTars(t, tarOf(t, fa), tarOf(t, fb))
			if err != nil {
				t.Fatal(err)
			}
			if ex.Differing != 1 {
				t.Fatalf("differing = %d, want 1", ex.Differing)
			}
			if c.class != "" {
				if len(ex.Unexplained) != 0 || ex.Classes[c.class] != 1 {
					t.Fatalf("want class %s, got %+v", c.class, ex)
				}
				return
			}
			if len(ex.Unexplained) != 1 || !strings.Contains(ex.Unexplained[0].Reason, c.reasonSubstr) {
				t.Fatalf("want unexplained %q, got %+v", c.reasonSubstr, ex)
			}
		})
	}
}

func TestExplainDiffTrimsLaQuote(t *testing.T) {
	fp := &fprint{parts: map[string]string{}}
	fingerprintText(fp, []byte("x=' -lm -L/seed1/b'\n"), ExplainOpts{OldPrefix: "/seed1/"})
	fq := &fprint{parts: map[string]string{}}
	fingerprintText(fq, []byte("x=' -lm'\n"), ExplainOpts{OldPrefix: "/seed1/"})
	if fp.parts["text"] != fq.parts["text"] || fp.hits != 1 {
		t.Fatalf("the closing quote of a dropped argument must stay: %v %v hits=%d", fp.parts, fq.parts, fp.hits)
	}
}

func TestExplainDiffMetadataAndIdentical(t *testing.T) {
	a := tarOf(t, tarFile{"same", []byte("x")}, tarFile{"mode", []byte("x")}, tarFile{"gone", []byte("x")})
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range []tar.Header{{Name: "same", Mode: 0o644, Size: 1}, {Name: "mode", Mode: 0o755, Size: 1}, {Name: "new", Mode: 0o644, Size: 1}} {
		h.Typeflag = tar.TypeReg
		tw.WriteHeader(&h)
		tw.Write([]byte("x"))
	}
	tw.Close()
	ex, err := explainTars(t, a, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if ex.Differing != 3 || len(ex.Unexplained) != 3 || len(ex.Classes) != 0 {
		t.Fatalf("metadata, missing and extra entries are never explained: %+v", ex)
	}
	for i := 1; i < len(ex.Unexplained); i++ {
		if ex.Unexplained[i-1].Path >= ex.Unexplained[i].Path {
			t.Fatalf("unexplained not sorted: %+v", ex.Unexplained)
		}
	}
	same, err := explainTars(t, a, a)
	if err != nil || same.Differing != 0 {
		t.Fatalf("identical trees: %+v %v", same, err)
	}
}

func TestExplainDiffRefusals(t *testing.T) {
	a := tarOf(t, tarFile{"f", []byte("a")})
	la, _ := ListTar(bytes.NewReader(a))
	open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(a)), nil }
	for _, o := range []ExplainOpts{{"", "/x/"}, {"/x/", "/x/"}} {
		if _, err := ExplainDiff(la, la, open, open, o); err == nil {
			t.Errorf("prefixes %+v accepted", o)
		}
	}
}

// A file that decodes to more entries or rows than the bound is refused, not
// decoded to the end: the bound is a refusal, not a truncation.
func TestExplainDiffBounds(t *testing.T) {
	a, b := buildSpec(elfSpec{dir: "/seed1/", text: "c"}), buildSpec(elfSpec{dir: "/rebuild/", text: "c"})
	for _, tc := range []struct {
		name string
		set  func() func()
	}{
		{"entries", func() func() { old := maxExplainDIEs; maxExplainDIEs = 0; return func() { maxExplainDIEs = old } }},
		{"rows", func() func() { old := maxExplainRows; maxExplainRows = 0; return func() { maxExplainRows = old } }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer tc.set()()
			ex, err := explainTars(t, tarOf(t, tarFile{"f", a}), tarOf(t, tarFile{"f", b}))
			if err != nil || len(ex.Unexplained) != 1 || !strings.Contains(ex.Unexplained[0].Reason, "more than") {
				t.Fatalf("bound not refused: %+v %v", ex, err)
			}
		})
	}
}

func TestFingerprintTarEntryLimit(t *testing.T) {
	data := tarOf(t, tarFile{"f", []byte("aaaa")})
	defer func(o int64) { maxTreeEntry = o }(maxTreeEntry)
	maxTreeEntry = 3
	open := func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }
	_, err := fingerprintTar(open, map[string]bool{"f": true}, ExplainOpts{OldPrefix: "/seed1/"})
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("an entry above the limit must be refused: %v", err)
	}
}

func FuzzFingerprint(f *testing.F) {
	f.Add(buildSpec(elfSpec{dir: "/seed1/", text: "code", buildID: "sha1"}))
	f.Add(buildSpec(elfSpec{dir: "/rebuild/", text: "c"}))
	f.Add(buildSpec(elfSpec{text: "c", noDebug: true}))
	f.Add([]byte("dependency_libs=' -L/seed1/x'\n"))
	f.Add([]byte("\x7fELF"))
	f.Fuzz(func(t *testing.T, data []byte) {
		fingerprintFile(data, ExplainOpts{OldPrefix: "/seed1/", NewPrefix: "/rebuild/"})
	})
}
