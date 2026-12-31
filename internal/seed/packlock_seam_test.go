package seed

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMarshalRefusesEncoderFailure(t *testing.T) {
	boom := errors.New("boom")
	old := marshalIndent
	t.Cleanup(func() { marshalIndent = old })
	marshalIndent = func(any, string, string) ([]byte, error) { return nil, boom }

	l := &PackLock{
		Version: PackLockVersion, Registry: "oci://r", Key: "k",
		Source:    "r@sha256:" + hex64,
		Artifacts: []PackLockItem{{"p", "1", "linux/x86-64", "sha256:" + hex64, []string{}}},
	}
	b, err := l.Marshal()
	if !errors.Is(err, boom) || b != nil {
		t.Fatalf("Marshal = %q, %v; want the encoder's error and no bytes", b, err)
	}
}

func TestListPacksRefusesUnrelatablePath(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "p"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p", "v1.tar.gz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	old := relPath
	t.Cleanup(func() { relPath = old })
	relPath = func(string, string) (string, error) { return "", boom }

	packs, err := ListPacks(dir)
	if !errors.Is(err, boom) || packs != nil {
		t.Fatalf("ListPacks = %v, %v; want the Rel error and no packs", packs, err)
	}
}

func TestPromoteRefusesUnrelatablePath(t *testing.T) {
	stage, out := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(stage, "v1.tar.gz"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	old := relPath
	t.Cleanup(func() { relPath = old })
	relPath = func(string, string) (string, error) { return "", boom }

	if err := promote(stage, out); !errors.Is(err, boom) {
		t.Fatalf("promote = %v; want the Rel error", err)
	}
	if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
		t.Fatalf("out = %v, %v; want it empty", left, err)
	}
}

const hex64 = "0000000000000000000000000000000000000000000000000000000000000000"
