package seed

import (
	"net"
	"time"
)

var testTime = time.Unix(1_700_000_000, 0)

// mkSocket leaves a unix socket file at p (the listener is closed, the file
// stays: Go does not unlink on Close when created via ListenUnix with unlink off).
func mkSocket(p string) error {
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		return err
	}
	l.SetUnlinkOnClose(false)
	return l.Close()
}
