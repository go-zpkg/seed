//go:build linux && !race

package seed

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// The bombs again, in a process that cannot take the memory of the machine: were
// one to go off, this process alone would die of it. The race detector reserves
// more address space than the limit, so ci.yml runs this test by itself.
func TestReadELFBombsUnderAMemoryLimit(t *testing.T) {
	const child = "SEED_TEST_BOMBS"
	if os.Getenv(child) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReadELFBombsUnderAMemoryLimit$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1", "GOMEMLIMIT=256MiB")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "all bombs read") {
			t.Errorf("%v\n%s", err, out)
		}
		return
	}
	files := bombs(t)
	limit := syscall.Rlimit{Cur: 2 << 30, Max: 2 << 30}
	if err := syscall.Setrlimit(syscall.RLIMIT_AS, &limit); err != nil {
		t.Fatal(err)
	}
	for _, b := range files {
		err := readOne(t, strings.NewReader(b.data))
		if refused := err != nil && strings.Contains(err.Error(), b.want); refused != (b.want != "") {
			t.Errorf("%s: %v, want %q", b.name, err, b.want)
		}
	}
	t.Log("all bombs read")
}
