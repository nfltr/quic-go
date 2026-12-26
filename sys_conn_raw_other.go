//go:build darwin || freebsd

package quic

import (
	"net"
	"syscall"
)

// writeNow and newRawBatchConn: only linux reads and writes directly
// (sys_conn_raw_linux.go).
func (c *oobConn) writeNow([]byte, net.Addr, []byte) bool { return false }

func newRawBatchConn(c batchConn, _ syscall.RawConn) batchConn { return c }
