//go:build linux

package quic

import (
	"encoding/binary"
	"net"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/nfltr/quic-go/internal/monotime"
)

// The socket's reads and writes (nfltr fork) are system calls that never
// block: the socket is non-blocking, and a wait for it is the poller's.
// They go to the kernel directly (RawSyscall), not announced to the Go
// scheduler as calls that may block. An announced one wakes the runtime's
// monitor thread (sysmon) whenever every P was idle just before, and sysmon
// then polls every 20 µs until it finds them all idle again: a connection
// receiving at a phone's Wi-Fi rate is idle between most batches, so that
// one thread made a third of the process's context switches.
// A fast socket keeps the announced calls (pace).
// Whatever a direct call does not settle goes the usual way, which waits
// or returns the error as before. Packets, their order and who writes them
// are unchanged. Guards: TestRawRead*, TestRawWrite*.

// A connection that never idles does not wake the monitor thread by its
// calls, and wants that thread: it hands a long call's P to other work. So
// a socket that moves more than directMost uses the usual calls.
const (
	directMost = 200e6 // bytes per second, both directions
	paceEvery  = 100 * time.Millisecond
)

// pace is how fast a socket moves bytes.
type pace struct {
	bytes atomic.Int64
	fast  atomic.Bool   // over directMost in the last window
	start monotime.Time // of this window (the read loop's)
}

// at closes the window once it is paceEvery long.
func (p *pace) at(now monotime.Time) {
	if d := now.Sub(p.start); d >= paceEvery {
		p.fast.Store(float64(p.bytes.Swap(0)) > directMost*d.Seconds())
		p.start = now
	}
}

type mmsghdr struct {
	hdr unix.Msghdr
	n   uint32
}

// rawBatchConn reads batches with direct recvmmsg calls. ReadBatch is not
// for concurrent use (the transport's one read loop).
type rawBatchConn struct {
	batchConn // reads what a direct call does not settle
	raw       syscall.RawConn
	pace      pace

	hs    [batchSize]mmsghdr
	iovs  [batchSize]unix.Iovec
	names [batchSize]unix.RawSockaddrInet6
	call  func(fd uintptr) bool // recv, bound once
	want  int
	got   int
	errno syscall.Errno

	last     unix.RawSockaddrInet6 // the newest sender, and its address
	lastAddr *net.UDPAddr
}

func newRawBatchConn(c batchConn, raw syscall.RawConn) batchConn { // c reads raw too, never a wrapper's reads
	r := &rawBatchConn{batchConn: c, raw: raw}
	r.call = r.recv
	return r
}

func (r *rawBatchConn) recv(fd uintptr) bool {
	n, _, errno := unix.RawSyscall6(unix.SYS_RECVMMSG, fd, uintptr(unsafe.Pointer(&r.hs[0])), uintptr(r.want), unix.MSG_DONTWAIT, 0, 0)
	r.got, r.errno = int(n), errno
	return errno != unix.EAGAIN
}

func (r *rawBatchConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	n, err := r.read(ms, flags)
	got := 0
	for i := range n {
		got += ms[i].N
	}
	r.pace.bytes.Add(int64(got))
	r.pace.at(monotime.Now())
	return n, err
}

func (r *rawBatchConn) read(ms []ipv4.Message, flags int) (int, error) {
	if r.pace.fast.Load() || flags != 0 || len(ms) == 0 || len(ms) > batchSize {
		return r.batchConn.ReadBatch(ms, flags)
	}
	for i := range ms {
		if len(ms[i].Buffers) != 1 || len(ms[i].Buffers[0]) == 0 {
			return r.batchConn.ReadBatch(ms, flags)
		}
		b, h := ms[i].Buffers[0], &r.hs[i].hdr
		r.iovs[i].Base = &b[0]
		r.iovs[i].SetLen(len(b))
		*h = unix.Msghdr{Name: (*byte)(unsafe.Pointer(&r.names[i])), Namelen: unix.SizeofSockaddrInet6, Iov: &r.iovs[i]}
		h.SetIovlen(1)
		if oob := ms[i].OOB; len(oob) > 0 {
			h.Control = &oob[0]
			h.SetControllen(len(oob))
		}
	}
	r.want = len(ms)
	if err := r.raw.Read(r.call); err != nil {
		return 0, err
	}
	if r.errno != 0 {
		return r.batchConn.ReadBatch(ms, flags)
	}
	for i := range r.got {
		h := &r.hs[i]
		ms[i].N, ms[i].NN, ms[i].Flags = int(h.n), int(h.hdr.Controllen), int(h.hdr.Flags)
		ms[i].Addr = r.addr(&r.names[i])
	}
	return r.got, nil
}

// addr is sa as the net package gives it; a sender's packets share one.
func (r *rawBatchConn) addr(sa *unix.RawSockaddrInet6) net.Addr {
	switch sa.Family {
	case unix.AF_INET:
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		*sa = unix.RawSockaddrInet6{Family: sa4.Family, Port: sa4.Port, Flowinfo: binary.NativeEndian.Uint32(sa4.Addr[:])}
	case unix.AF_INET6:
	default:
		return nil
	}
	if r.lastAddr != nil && *sa == r.last {
		return r.lastAddr
	}
	a := &net.UDPAddr{Port: int(ntohs(sa.Port))}
	if sa.Family == unix.AF_INET {
		a.IP = binary.NativeEndian.AppendUint32(nil, sa.Flowinfo)
	} else {
		a.IP = append(net.IP(nil), sa.Addr[:]...)
		if sa.Scope_id != 0 {
			a.Zone = strconv.Itoa(int(sa.Scope_id))
			if ifi, err := net.InterfaceByIndex(int(sa.Scope_id)); err == nil {
				a.Zone = ifi.Name
			}
		}
	}
	r.last, r.lastAddr = *sa, a
	return a
}

func ntohs(p uint16) uint16 {
	return binary.BigEndian.Uint16(binary.NativeEndian.AppendUint16(nil, p))
}

// writeNow sends b (one packet, or a GSO batch whose segment size is in
// oob) in one attempt that never waits; false: not sent.
func (c *oobConn) writeNow(b []byte, addr net.Addr, oob []byte) bool {
	ua, ok := addr.(*net.UDPAddr)
	r, direct := c.batchConn.(*rawBatchConn)
	if _, own := c.OOBCapablePacketConn.(*net.UDPConn); !own || !direct || !ok || len(b) == 0 {
		return false // a wrapper's WriteMsgUDP is its own
	}
	r.pace.bytes.Add(int64(len(b)))
	if r.pace.fast.Load() {
		return false
	}
	var name unix.RawSockaddrInet6
	nameLen := uint32(unix.SizeofSockaddrInet6)
	port := ntohs(uint16(ua.Port))
	switch c.family.get(c.raw) {
	case unix.AF_INET:
		ip := ua.IP.To4()
		if ip == nil {
			return false
		}
		sa := (*unix.RawSockaddrInet4)(unsafe.Pointer(&name))
		sa.Family, sa.Port = unix.AF_INET, port
		copy(sa.Addr[:], ip)
		nameLen = unix.SizeofSockaddrInet4
	case unix.AF_INET6:
		ip := ua.IP.To16()
		if ip == nil || ua.Zone != "" {
			return false
		}
		name.Family, name.Port = unix.AF_INET6, port
		copy(name.Addr[:], ip)
	default:
		return false
	}
	iov := unix.Iovec{Base: &b[0]}
	iov.SetLen(len(b))
	h := unix.Msghdr{Name: (*byte)(unsafe.Pointer(&name)), Namelen: nameLen, Iov: &iov}
	h.SetIovlen(1)
	if len(oob) > 0 {
		h.Control = &oob[0]
		h.SetControllen(len(oob))
	}
	var errno syscall.Errno
	err := c.raw.Write(func(fd uintptr) bool {
		_, _, errno = unix.RawSyscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&h)), unix.MSG_DONTWAIT)
		return true // one attempt: never wait for the socket
	})
	return err == nil && errno == 0
}
