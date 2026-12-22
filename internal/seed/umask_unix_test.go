//go:build unix

package seed

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// mk creates a small tree whose modes come from the process umask only.
func mk(t *testing.T, root string, _ int) {
	t.Helper()
	for _, d := range []string{root, filepath.Join(root, "usr"), filepath.Join(root, "usr", "bin")} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	for p, m := range map[string]os.FileMode{"usr/bin/tool": 0o777, "etc": 0o666} {
		f, err := os.OpenFile(filepath.Join(root, p), os.O_WRONLY|os.O_CREATE|os.O_EXCL, m)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("x")
		f.Close()
	}
	if err := os.Symlink("usr/bin", filepath.Join(root, "bin")); err != nil {
		t.Fatal(err)
	}
}

// The same build under the developer's umask (002) and the runner's (022) must
// archive to the same bytes. Not parallel: the umask is process-wide.
func TestTarDirIsIndependentOfTheUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })

	build := func(mask int) []byte {
		syscall.Umask(mask)
		root := filepath.Join(t.TempDir(), "root")
		// Everything below is made the way a build makes it: through the umask.
		mk(t, root, mask)
		return tarBytes(t, root)
	}
	a, b := build(0o022), build(0o002)
	if !bytes.Equal(a, b) {
		t.Fatal("the archive depends on the umask")
	}
	// And the layer records no group-write bit at all.
	l, err := ListTar(bytes.NewReader(a))
	if err != nil {
		t.Fatal(err)
	}
	for p, e := range l.Entries {
		if e.Type != "symlink" && e.Mode&0o020 != 0 {
			t.Errorf("%s: mode %04o has group-write", p, e.Mode)
		}
		if e.Type == "symlink" && e.Mode != 0o777 {
			t.Errorf("%s: symlink mode %04o", p, e.Mode)
		}
	}
}
