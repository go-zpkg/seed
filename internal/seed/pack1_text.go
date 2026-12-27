package seed

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

const (
	// maxPkgConfig bounds a pkg-config file, which is read whole to be
	// rewritten: the largest of seed1 is under 2 KiB.
	maxPkgConfig = 64 << 10
	// maxShebang is what is read of an executable to see its first line. The
	// kernel itself reads no more than 256 bytes of it.
	maxShebang = 256
)

// relocateText returns the body of the regular file rel with the two kinds of
// text that name the /usr prefix and are useless once the artifact is installed
// under another one rewritten: pkg-config files, and the interpreter line of an
// executable script. Everything else is returned as the stream it came in, so a
// large file is never held in memory. The returned size is that of the returned
// body.
//
// These are the rules zpkb applies to what it builds. A script that names /usr
// further down (bison's yacc, glibc's ldd) is not rewritten: that takes knowing
// the script.
func relocateText(rel string, mode, size int64, r io.Reader) (io.Reader, int64, bool, error) {
	if isPkgConfig(rel) {
		if size > maxPkgConfig {
			return nil, 0, false, fmt.Errorf("a pkg-config file of %d bytes, more than %d", size, maxPkgConfig)
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, 0, false, err
		}
		out, changed := relocatePkgConfig(string(b))
		return strings.NewReader(out), int64(len(out)), changed, nil
	}
	if mode&0o111 == 0 {
		return r, size, false, nil
	}
	head := make([]byte, min(size, maxShebang))
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, 0, false, err
	}
	out, changed, err := relocateShebang(head, size > maxShebang)
	if err != nil {
		return nil, 0, false, err
	}
	return io.MultiReader(bytes.NewReader(out), r), size + int64(len(out)-len(head)), changed, nil
}

// isPkgConfig says rel is a pkg-config file two directories below the prefix,
// which is what the ${pcfiledir}/../.. of relocatePkgConfig supposes.
func isPkgConfig(rel string) bool {
	dir := path.Dir(rel)
	return (dir == "lib/pkgconfig" || dir == "share/pkgconfig") && path.Ext(rel) == ".pc"
}

// relocatePkgConfig replaces the path /usr, alone or leading a longer path, by
// the prefix the file is found under. A /usr inside another path (/opt/usr) or
// a longer name (/usrlocal) is left alone.
func relocatePkgConfig(s string) (string, bool) {
	const usr = "/usr"
	var out strings.Builder
	changed := false
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], usr) && startsPath(s[:i]) && endsName(s[i+len(usr):]) {
			out.WriteString("${pcfiledir}/../..")
			i += len(usr)
			changed = true
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), changed
}

// startsPath says a path may begin after before: at the start, after a
// separator, or stuck to a -I or -L flag.
func startsPath(before string) bool {
	return before == "" || strings.ContainsRune("= \t\n\"':,", rune(before[len(before)-1])) ||
		strings.HasSuffix(before, "-I") || strings.HasSuffix(before, "-L")
}

// endsName says the path component before after is complete.
func endsName(after string) bool {
	return after == "" || strings.ContainsRune("/ \t\r\n\"':,", rune(after[0]))
}

// relocateShebang rewrites "#!/usr/bin/perl" as "#!/usr/bin/env perl": the
// interpreter is another artifact, installed under its own prefix and found
// through PATH. /bin/sh and /usr/bin/env exist on every host and are kept. head
// is the start of the file; more says the file goes on after it.
func relocateShebang(head []byte, more bool) ([]byte, bool, error) {
	if !bytes.HasPrefix(head, []byte("#!")) {
		return head, false, nil
	}
	line, _, whole := bytes.Cut(head, []byte("\n"))
	if !whole && more {
		return nil, false, fmt.Errorf("an interpreter line longer than %d bytes", maxShebang)
	}
	f := strings.Fields(string(line[2:]))
	if len(f) == 0 || !path.IsAbs(f[0]) || f[0] == "/bin/sh" || f[0] == "/usr/bin/env" {
		return head, false, nil
	}
	// env takes one argument from a #! line: an option would become part of
	// the name of the program. No script of seed1 has one.
	if len(f) > 1 {
		return nil, false, errors.New("an interpreter line with arguments: " + fmt.Sprintf("%q", line))
	}
	program := path.Base(f[0])
	if !programRE.MatchString(program) {
		return nil, false, fmt.Errorf("an interpreter env would not run by its name: %q", line)
	}
	return append([]byte("#!/usr/bin/env "+program), head[len(line):]...), true, nil
}

// programRE is the name of a program env looks up in PATH. It leaves out what
// env reads as something else: an option (-i), a variable (A=b), a path (/, ..).
var programRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*$`)
