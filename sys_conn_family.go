//go:build darwin || linux

package quic

import (
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// familyOnce is the socket's address family, read once.
type familyOnce struct {
	once sync.Once
	v    int // unix.AF_INET, unix.AF_INET6; 0: unknown
}

func (f *familyOnce) get(raw syscall.RawConn) int {
	f.once.Do(func() {
		_ = raw.Control(func(fd uintptr) {
			switch sa, _ := unix.Getsockname(int(fd)); sa.(type) {
			case *unix.SockaddrInet4:
				f.v = unix.AF_INET
			case *unix.SockaddrInet6:
				f.v = unix.AF_INET6
			}
		})
	})
	return f.v
}
