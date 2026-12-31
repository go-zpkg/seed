package seed

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

const (
	dg         = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	testSource = "r@" + dg
)

func TestMarshalOrder(t *testing.T) {
	l := &PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{
		{"b", "1", "linux/x86-64", dg, []string{}},
		{"a", "2", "linux/x86-64", dg, []string{}},
		{"a", "1", "linux/x86-64", dg, []string{}},
		{"a", "1", "linux/arm64", dg, []string{}},
	}}
	b, err := l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	order := []string{
		"\"project\": \"a\",\n      \"version\": \"1\",\n      \"platform\": \"linux/arm64\"",
		"\"project\": \"a\",\n      \"version\": \"1\",\n      \"platform\": \"linux/x86-64\"",
		"\"project\": \"a\",\n      \"version\": \"2\"",
		"\"project\": \"b\"",
	}
	last := -1
	for _, o := range order {
		i := strings.Index(got, o)
		if i < 0 || i < last {
			t.Fatalf("entry %q missing or out of order in\n%s", o, got)
		}
		last = i
	}
	// the caller's slice is left as it was.
	if l.Artifacts[0].Project != "b" {
		t.Error("Marshal reordered the caller's lock")
	}
}

func TestListPacksMissingDir(t *testing.T) {
	_, err := ListPacks(filepath.Join(t.TempDir(), "absent"))
	if err == nil || strings.Contains(err.Error(), "holds no tarball") {
		t.Fatalf("a missing directory is a read error, not an empty one: %v", err)
	}
	if _, err := PublishPacks(filepath.Join(t.TempDir(), "absent"), "p", "oci://r", "K", testSource,
		func(PackFile, string) error { t.Fatal("published"); return nil }); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("PublishPacks over a missing directory must fail on the read, got %v", err)
	}
}

func TestListPacksNames(t *testing.T) {
	for _, rel := range []string{"v1.tar.gz", "x/notv.tar.gz", "x/v1.zip"} {
		dir := t.TempDir()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("a"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ListPacks(dir); err == nil || !strings.Contains(err.Error(), "is not <project>/v<version>.tar.gz") {
			t.Errorf("%s: want the name refusal, got %v", rel, err)
		}
	}
}

func TestListPacksUnreadable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permissions are not enforced here")
	}
	dir := t.TempDir()
	writePack(t, dir, "x", "1", "a")
	p := filepath.Join(dir, "x", "v1.tar.gz")
	if err := os.Chmod(p, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ListPacks(dir); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("want permission denied, got %v", err)
	}
}

func TestListPacksUndigestable(t *testing.T) {
	dir := t.TempDir()
	writePack(t, dir, "x", "1", "a")
	// a tarball that opens, then fails to read (a bad disk).
	boom := errors.New("read failed")
	old := openPack
	t.Cleanup(func() { openPack = old })
	openPack = func(string) (io.ReadCloser, error) { return io.NopCloser(iotest.ErrReader(boom)), nil }
	if _, err := ListPacks(dir); !errors.Is(err, boom) {
		t.Fatalf("want a read error, got %v", err)
	}
}

// A consumer builds paths from the names of a lock.
func TestValidateRefusesUnusableNames(t *testing.T) {
	good := PackLockItem{"gnu.org/gcc", "15.2.0", "linux/x86-64", dg, []string{}}
	check := func(it PackLockItem) error {
		l := &PackLock{Version: 1, Registry: "oci://r/x", Key: "K", Source: testSource, Artifacts: []PackLockItem{it}}
		return l.Validate()
	}
	if err := check(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../x", "a/../x", "/a", "a/", "a//b", ".a", "a b", "a\nb", "-a", "a:b", "a@b", "é"} {
		for i := range 3 {
			it := good
			*[]*string{&it.Project, &it.Version, &it.Platform}[i] = bad
			if err := check(it); err == nil || !strings.Contains(err.Error(), "a name holds more") {
				t.Errorf("field %d = %q: err = %v", i, bad, err)
			}
		}
	}
}

func TestPublishPacksRecipeNotWritable(t *testing.T) {
	dir := t.TempDir()
	writeTarPack(t, dir, "x", "1")
	// a directory where the recipe file goes.
	if err := os.Mkdir(filepath.Join(dir, "x", "v1.tar.gz.recipe"), 0o755); err != nil {
		t.Fatal(err)
	}
	lock, err := PublishPacks(dir, "linux/x86-64", "oci://r/x", "K", testSource,
		func(PackFile, string) error { t.Fatal("published without a recipe"); return nil })
	if err == nil || !strings.Contains(err.Error(), "v1.tar.gz.recipe") || lock != nil {
		t.Fatalf("want a write error and no lock, got %v %v", lock, err)
	}
}
