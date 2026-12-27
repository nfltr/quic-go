package self_test

import (
	"context"
	"crypto/sha256"
	"io"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
	"github.com/nfltr/quic-go/testutils/simnet"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dfConn is a simulated connection whose packets are never fragmented, so
// the connection on it searches the path MTU: the search asks for a socket
// that takes the Don't Fragment bit, and udp is one (it carries nothing).
type dfConn struct {
	*simnet.SimConn
	udp *net.UDPConn
}

func (c dfConn) SyscallConn() (syscall.RawConn, error) { return c.udp.SyscallConn() }

// sizePath is a link of 100 Mbit/s to the server; drop says which packets on
// it get lost, largest keeps the size of the largest one sent since it was
// last set to 0.
type sizePath struct {
	reorderRouter

	drop    func(size int) bool
	largest atomic.Int64
}

func (r *sizePath) SendPacket(p simnet.Packet) error {
	if p.To.String() != r.to.String() {
		return r.reorderRouter.SendPacket(p)
	}
	n := int64(len(p.Data))
	for {
		old := r.largest.Load()
		if n <= old || r.largest.CompareAndSwap(old, n) {
			break
		}
	}
	if r.drop(len(p.Data)) {
		return nil
	}
	return r.reorderRouter.SendPacket(p)
}

// blackHoleTransfer sends size bytes to the server over a path of 20 ms and
// calls at (in the bubble) once the server has read half of them. It returns
// how long the second half took.
func blackHoleTransfer(t *testing.T, cc quic.CongestionControl, size, window int, path *sizePath, at func(), after func(*quic.Conn, *quic.SendStream)) time.Duration {
	t.Helper()
	addrClient := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
	addrServer := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
	path.to = addrServer
	path.rate = 100e6
	path.queue = 50 * time.Millisecond
	path.rng = rand.New(rand.NewPCG(3, 4))
	n := &simnet.Simnet{Router: path}
	settings := simnet.NodeBiDiLinkSettings{Latency: 10 * time.Millisecond}
	clientConn := n.NewEndpoint(addrClient, settings)
	serverConn := n.NewEndpoint(addrServer, settings)
	require.NoError(t, n.Start())
	defer n.Close()
	defer clientConn.Close()
	defer serverConn.Close()

	// The peer's keep-alives reach the sender all along: the idle timeout
	// alone never ends such a connection.
	qc := getQuicConfig(&quic.Config{
		CongestionControl:          cc,
		KeepAlivePeriod:            time.Second,
		MaxIdleTimeout:             5 * time.Second,
		MaxStreamReceiveWindow:     uint64(window),
		MaxConnectionReceiveWindow: uint64(window),
	})
	ln, err := quic.Listen(serverConn, getTLSConfig(), qc)
	require.NoError(t, err)
	defer ln.Close()

	data := make([]byte, size)
	rand.NewChaCha8([32]byte{1}).Read(data)
	type result struct {
		sum  [32]byte
		took time.Duration
		err  error
	}
	done := make(chan result, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := ln.Accept(context.Background())
		if err != nil {
			done <- result{err: err}
			return
		}
		str, err := conn.AcceptUniStream(context.Background())
		if err != nil {
			done <- result{err: err}
			return
		}
		h := sha256.New()
		if _, err := io.CopyN(h, str, int64(size/2)); err != nil {
			done <- result{err: err}
			return
		}
		at()
		start := time.Now()
		_, err = io.CopyN(h, str, int64(size-size/2))
		done <- result{sum: [32]byte(h.Sum(nil)), took: time.Since(start), err: err}
		io.Copy(io.Discard, str)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.Dial(ctx, dfConn{clientConn, newUDPConnLocalhost(t)}, serverConn.LocalAddr(), getTLSClientConfig(), qc)
	require.NoError(t, err)
	defer func() {
		conn.CloseWithError(0, "")
		// The path may lose the packet that says so: the server then learns
		// it from the answer to its keep-alive, or from its idle timeout.
		<-serverDone
	}()
	str, err := conn.OpenUniStream()
	require.NoError(t, err)
	go str.Write(data)

	select {
	case r := <-done:
		require.NoError(t, r.err)
		require.Equal(t, sha256.Sum256(data), r.sum)
		if after != nil {
			after(conn, str)
		}
		return r.took
	case <-time.After(2 * time.Minute):
		t.Fatalf("the transfer stopped for good: %+v", conn.ConnectionStats())
		return 0
	}
}

// TestMTUBlackHole: in the middle of a transfer the path stops carrying
// packets over 1250 bytes (a route change, a tunnel on the way), silently.
// The transfer goes on with smaller ones, and once the path carries large
// packets again they are found again.
func TestMTUBlackHole(t *testing.T) {
	for _, cc := range []struct {
		name string
		cc   quic.CongestionControl
	}{{"NewReno", quic.CongestionControlReno}, {"BBR", quic.CongestionControlBBR}} {
		t.Run(cc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var hole atomic.Bool
				path := &sizePath{drop: func(size int) bool { return hole.Load() && size > 1250 }}
				took := blackHoleTransfer(t, cc.cc, 20<<20, 1<<20, path,
					func() {
						assert.Greater(t, path.largest.Load(), int64(1300), "the path MTU was not found before the hole")
						hole.Store(true)
					},
					func(_ *quic.Conn, str *quic.SendStream) {
						path.largest.Store(0)
						for range 100 {
							str.Write(make([]byte, 10_000))
							time.Sleep(100 * time.Millisecond)
						}
						require.LessOrEqual(t, path.largest.Load(), int64(1200))
						hole.Store(false)
						time.Sleep(time.Minute)
						for range 100 {
							str.Write(make([]byte, 10_000))
							time.Sleep(100 * time.Millisecond)
						}
						require.Greater(t, path.largest.Load(), int64(1300), "the larger MTU was not found again")
					},
				)
				t.Logf("the second half took %s", took)
				require.Less(t, took, 3*time.Second)
			})
		})
	}
}

// TestLossIsNoMTUBlackHole: loss that has nothing to do with the size keeps
// the packet size, be it one packet in 50 or everything for two seconds.
func TestLossIsNoMTUBlackHole(t *testing.T) {
	for _, c := range []struct {
		name string
		rate float64
		gone time.Duration
	}{{"random", 0.02, 0}, {"blackout", 0, 2 * time.Second}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(1, 2))
				var lossy atomic.Bool
				var until atomic.Int64
				path := &sizePath{drop: func(int) bool {
					return time.Now().UnixNano() < until.Load() || lossy.Load() && rng.Float64() < c.rate
				}}
				blackHoleTransfer(t, quic.CongestionControlBBR, 10<<20, 32<<20, path,
					func() {
						lossy.Store(true)
						until.Store(time.Now().Add(c.gone).UnixNano())
					},
					func(_ *quic.Conn, str *quic.SendStream) {
						path.largest.Store(0)
						str.Write(make([]byte, 100_000))
						time.Sleep(time.Second)
						require.Greater(t, path.largest.Load(), int64(1300), "the packets got smaller")
					},
				)
			})
		})
	}
}
