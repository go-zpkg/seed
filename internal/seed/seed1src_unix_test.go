//go:build unix

package seed

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
)

func notRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permissions do not bind root")
	}
}

// A pipe cannot be rewound: checkFile must report that, not hash an empty
// stream the second time.
func TestCheckFileSeekFailure(t *testing.T) {
	signer := newEntity(t, "signer")
	content := []byte("through a pipe")
	s := SrcPin{Name: "n", SHA256: hexSum(content), Signer: fprOf(signer)}
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	go func() {
		w, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		w.Write(content)
		w.Close()
	}()
	err := checkFile(s, p, detach(t, signer, content), openpgp.EntityList{signer})
	if !errors.Is(err, syscall.ESPIPE) {
		t.Fatalf("%v", err)
	}
}

func lock(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(p, 0o755) })
}

func TestFetchSourcesPermissionErrors(t *testing.T) {
	notRoot(t)
	f := newFixture(t)
	t.Run("output parent not writable: nothing is requested", func(t *testing.T) {
		parent := t.TempDir()
		lock(t, parent, 0o500)
		requests := 0
		c := f.hooked(func(*http.Request) { requests++ })
		err := FetchSources(f.pins, f.keys, filepath.Join(parent, "out"), f.mirror, c)
		if !errors.Is(err, fs.ErrPermission) || requests != 0 {
			t.Fatalf("%v, %d requests", err, requests)
		}
	})
	t.Run("output directory not writable", func(t *testing.T) {
		out := t.TempDir()
		lock(t, out, 0o500)
		err := FetchSources(f.pins, f.keys, out, f.mirror, f.srv.Client())
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("%v", err)
		}
	})
}

func TestVerifySourcesPermissionErrors(t *testing.T) {
	notRoot(t)
	f := newFixture(t)
	for _, name := range []string{"PINS", "plain-1.tar.gz.sig"} {
		t.Run(name, func(t *testing.T) {
			out := fetched(t, f)
			lock(t, filepath.Join(out, name), 0o000)
			err := VerifySources(f.pins, f.keys, out, f.mirror)
			if !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("%v", err)
			}
		})
	}
}
