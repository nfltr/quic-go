//go:build linux

package quic

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/nfltr/quic-go/internal/monotime"
	"github.com/nfltr/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

// noBatchConn fails a read that the direct call should have settled.
type noBatchConn struct{ t *testing.T }

func (c noBatchConn) ReadBatch([]ipv4.Message, int) (int, error) {
	c.t.Error("read the usual way")
	return 0, errors.New("read the usual way")
}

func batch(n int) []ipv4.Message {
	ms := make([]ipv4.Message, n)
	for i := range ms {
		ms[i] = ipv4.Message{Buffers: [][]byte{make([]byte, 1500)}, OOB: make([]byte, oobBufferSize)}
	}
	return ms
}

func rawPair(t *testing.T, network string, rx, tx *net.UDPAddr) (r, w *net.UDPConn) {
	t.Helper()
	r, err := net.ListenUDP(network, rx)
	if err != nil {
		t.Skipf("no %s here: %s", network, err)
	}
	t.Cleanup(func() { r.Close() })
	w, err = net.ListenUDP(network, tx)
	require.NoError(t, err)
	t.Cleanup(func() { w.Close() })
	return r, w
}

// TestRawReadIsTheUsualRead: a direct read gives the packets, addresses,
// control messages and flags golang.org/x/net gives, for each kind of
// socket, a sender after another included.
func TestRawReadIsTheUsualRead(t *testing.T) {
	v4, v6 := net.IPv4(127, 0, 0, 1), net.IPv6loopback
	for _, c := range []struct {
		name, network string
		rx, tx, to    net.IP
	}{{"v4", "udp4", v4, v4, v4}, {"v6", "udp6", v6, v6, v6}, {"dual stack, v4 sender", "udp", nil, nil, v4}} {
		t.Run(c.name, func(t *testing.T) {
			r, w := rawPair(t, c.network, &net.UDPAddr{IP: c.rx}, &net.UDPAddr{IP: c.tx})
			_, w2 := rawPair(t, c.network, &net.UDPAddr{IP: c.rx}, &net.UDPAddr{IP: c.tx})
			raw, err := r.SyscallConn()
			require.NoError(t, err)
			require.NoError(t, raw.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1)
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1)
			}))
			to := &net.UDPAddr{IP: c.to, Port: r.LocalAddr().(*net.UDPAddr).Port}
			usual, direct := ipv4.NewPacketConn(r), newRawBatchConn(noBatchConn{t}, raw)
			require.NoError(t, r.SetReadDeadline(time.Now().Add(10*time.Second)))
			var got [2][]ipv4.Message
			for i, bc := range []batchConn{usual, direct} {
				for j, from := range []*net.UDPConn{w, w2, w, w} {
					_, err := from.WriteToUDP(bytes.Repeat([]byte{byte('a' + j)}, 10+j), to)
					require.NoError(t, err)
				}
				for len(got[i]) < 4 {
					ms := batch(batchSize)
					n, err := bc.ReadBatch(ms, 0)
					require.NoError(t, err)
					got[i] = append(got[i], ms[:n]...)
				}
			}
			for j := range 4 {
				u, d := got[0][j], got[1][j]
				require.Equal(t, u.Buffers[0][:u.N], d.Buffers[0][:d.N])
				require.Equal(t, u.Addr, d.Addr)
				require.Equal(t, u.OOB[:u.NN], d.OOB[:d.NN])
				require.NotZero(t, d.NN)
				require.Equal(t, u.Flags, d.Flags)
			}
		})
	}
}

// TestRawReadZone: a link-local sender keeps its zone, one whose
// interface is gone its number.
func TestRawReadZone(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	require.NoError(t, err)
	r := &rawBatchConn{}
	sa := unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: 0x3412, Scope_id: uint32(lo.Index)}
	copy(sa.Addr[:], net.ParseIP("fe80::1"))
	require.Equal(t, "lo", r.addr(&sa).(*net.UDPAddr).Zone)
	sa.Scope_id = 1 << 30
	require.Equal(t, "1073741824", r.addr(&sa).(*net.UDPAddr).Zone)
}

// TestRawReadWaitsAndEnds: a read of an empty socket waits for its next
// packet, and ends at the deadline and at the close with the net
// package's errors.
func TestRawReadWaitsAndEnds(t *testing.T) {
	r, w := rawPair(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil)
	raw, err := r.SyscallConn()
	require.NoError(t, err)
	bc := newRawBatchConn(noBatchConn{t}, raw)
	type res struct {
		n   int
		err error
	}
	read := func() chan res {
		c := make(chan res, 1)
		go func() { n, err := bc.ReadBatch(batch(2), 0); c <- res{n, err} }()
		return c
	}
	next := func(c chan res) res {
		select {
		case v := <-c:
			return v
		case <-time.After(10 * time.Second):
			t.Fatal("the read did not end")
			return res{}
		}
	}
	c := read()
	select {
	case v := <-c:
		t.Fatalf("a read of an empty socket returned %v", v)
	case <-time.After(20 * time.Millisecond):
	}
	_, err = w.WriteToUDP([]byte("x"), r.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	require.Equal(t, res{1, nil}, next(c))
	require.NoError(t, r.SetReadDeadline(time.Now().Add(-time.Second)))
	require.ErrorIs(t, next(read()).err, os.ErrDeadlineExceeded)
	require.NoError(t, r.SetReadDeadline(time.Time{}))
	c = read()
	r.Close()
	require.ErrorIs(t, next(c).err, net.ErrClosed)
}

// TestRawWrite: a direct write sends the packet with its control
// messages; what it cannot send goes the usual way with its error, and a
// caller's own WriteMsgUDP is never passed by.
func TestRawWrite(t *testing.T) {
	r, w := rawPair(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	rc, err := newConn(r, true, sockOpts{})
	require.NoError(t, err)
	wc, err := newConn(w, true, sockOpts{})
	require.NoError(t, err)
	require.NoError(t, r.SetReadDeadline(time.Now().Add(10*time.Second)))

	require.True(t, wc.writeNow([]byte("direct"), r.LocalAddr(), wc.appendOOB(nil, r.LocalAddr(), 0, protocol.ECNCE)))
	p, err := rc.ReadPacket()
	require.NoError(t, err)
	require.Equal(t, "direct", string(p.data))
	require.Equal(t, protocol.ECNCE, p.ecn)
	require.Equal(t, w.LocalAddr().String(), p.remoteAddr.String())

	if wc.capabilities().GSO {
		n, err := wc.WritePacket([]byte("aabbc"), r.LocalAddr(), nil, 2, protocol.ECNNon)
		require.NoError(t, err)
		require.Equal(t, 5, n)
		for _, want := range []string{"aa", "bb", "c"} {
			p, err := rc.ReadPacket()
			require.NoError(t, err)
			require.Equal(t, want, string(p.data))
		}
	}

	_, err = wc.WritePacket(make([]byte, 1<<16), r.LocalAddr(), nil, 0, protocol.ECNNon)
	require.True(t, isSendMsgSizeErr(err), "too large: %v", err)

	own := &oobRecordingConn{UDPConn: w}
	oc, err := newConn(own, true, sockOpts{})
	require.NoError(t, err)
	_, err = oc.WritePacket([]byte("own"), r.LocalAddr(), nil, 0, protocol.ECNNon)
	require.NoError(t, err)
	require.Len(t, own.oobs, 1)

	w.Close()
	_, err = wc.WritePacket([]byte("closed"), r.LocalAddr(), nil, 0, protocol.ECNNon)
	require.ErrorIs(t, err, net.ErrClosed)
}

// TestRawWriteWaitsForRoom: a packet the socket has no room for is not
// dropped: the write waits, as the net package's does.
func TestRawWriteWaitsForRoom(t *testing.T) {
	r, w := rawPair(t, "udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	wc, err := newConn(w, true, sockOpts{})
	require.NoError(t, err)
	require.NoError(t, wc.raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, 1) // the least the kernel takes
	}))
	require.NoError(t, w.SetWriteDeadline(time.Now().Add(-time.Second)))
	_, err = wc.WritePacket([]byte("late"), r.LocalAddr(), nil, 0, protocol.ECNNon)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded, "the wait's error is the net package's")
	require.NoError(t, w.SetWriteDeadline(time.Time{}))
	for range 200 {
		_, err := wc.WritePacket(make([]byte, 1000), r.LocalAddr(), nil, 0, protocol.ECNNon)
		require.NoError(t, err)
	}
}

// countBatchConn counts the usual reads.
type countBatchConn struct {
	batchConn
	n int
}

func (c *countBatchConn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	c.n++
	return c.batchConn.ReadBatch(ms, flags)
}

// TestRawOnlyWhenPaced: a socket over directMost reads and writes the usual
// way, and directly again once it is slower. Both ways carry the packets.
func TestRawOnlyWhenPaced(t *testing.T) {
	var p pace
	now := monotime.Now()
	p.at(now)
	for i, s := range []struct {
		bytes int64
		after time.Duration
		fast  bool
	}{
		{directMost / 20, paceEvery, false}, // half of the most
		{directMost / 5, paceEvery, true},
		{directMost / 5, paceEvery / 2, true}, // no window yet
		{0, paceEvery / 2, true},              // the two halves are one window
		{directMost / 5, 10 * paceEvery, false},
	} {
		p.bytes.Add(s.bytes)
		now = now.Add(s.after)
		p.at(now)
		require.Equal(t, s.fast, p.fast.Load(), "window %d", i)
	}

	lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	r, w := rawPair(t, "udp4", lo, lo)
	require.NoError(t, r.SetReadDeadline(time.Now().Add(10*time.Second)))
	raw, err := r.SyscallConn()
	require.NoError(t, err)
	usual := &countBatchConn{batchConn: ipv4.NewPacketConn(r)}
	bc := newRawBatchConn(usual, raw).(*rawBatchConn)
	wc, err := newConn(w, true, sockOpts{})
	require.NoError(t, err)
	for _, fast := range []bool{true, false} {
		now := monotime.Now().Add(time.Hour) // the window stays open
		bc.pace.fast.Store(fast)
		bc.pace.start = now
		wp := &wc.batchConn.(*rawBatchConn).pace
		wp.fast.Store(fast)
		usual.n = 0
		require.Equal(t, !fast, wc.writeNow([]byte("tried"), r.LocalAddr(), nil))
		_, err := wc.WritePacket([]byte("sent"), r.LocalAddr(), nil, 0, protocol.ECNNon)
		require.NoError(t, err)
		require.NotZero(t, wp.bytes.Load(), "a write counts")
		var got []string
		for len(got) == 0 || got[len(got)-1] != "sent" {
			ms := batch(1)
			n, err := bc.ReadBatch(ms, 0)
			require.NoError(t, err)
			require.Equal(t, 1, n)
			got = append(got, string(ms[0].Buffers[0][:ms[0].N]))
		}
		if fast {
			require.Equal(t, []string{"sent"}, got)
			require.Equal(t, 1, usual.n)
		} else {
			require.Equal(t, []string{"tried", "sent"}, got)
			require.Zero(t, usual.n)
		}
		require.NotZero(t, bc.pace.bytes.Load(), "a read counts")
	}
}
