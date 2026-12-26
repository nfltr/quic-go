package self_test

import (
	"context"
	"io"
	"math/rand/v2"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
	"github.com/nfltr/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

// TestBulkAfterSlowSource: a BBR sender whose application has little to
// send for its first six round trips (32 KiB each, in small writes) and
// then 16 MiB at once, on a 100 Mbit/s path of 150 ms round trip. The path
// carries 16 MiB in 1.4 s; with the ramp to its rate the transfer takes
// 2.2 s. BBR leaves STARTUP at the trickle's rate (0.2 MB/s), as nothing tells
// it that the path has more; one that does not start it again when the bulk
// comes needs 13 to 19 s, growing a quarter every eight round trips. A relay's connection to a receiver is such a sender
// whenever the connection that feeds it loses a packet early.
//
// clean forces it: no randomness, 15 s every time while the end of STARTUP
// was final. 3pct is the same on a path that loses 3 % of its packets,
// where the ramp itself takes 3 to 4 s (5.7 s once in 1,000 runs): its
// limit only tells a ramp from a crawl.
func TestBulkAfterSlowSource(t *testing.T) {
	for _, c := range []struct {
		name  string
		loss  float64
		limit time.Duration
	}{{"clean", 0, 4 * time.Second}, {"3pct", 0.03, 10 * time.Second}} {
		t.Run(c.name, func(t *testing.T) { testBulkAfterSlowSource(t, c.loss, c.limit) })
	}
}

func testBulkAfterSlowSource(t *testing.T, loss float64, limit time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		const (
			rate    = 100e6
			rtt     = 150 * time.Millisecond
			rounds  = 6
			aRound  = 32 << 10
			every   = 5 * time.Millisecond
			bulk    = 16 << 20
			window  = 1 << 20
			ticks   = int(rounds * rtt / every)
			trickle = rounds * aRound / ticks * ticks
		)
		addrClient := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
		addrServer := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
		router := &reorderRouter{to: addrServer, rate: rate, queue: rtt, rng: rand.New(rand.NewPCG(reorderSeed.Add(1), 2))}
		n := &simnet.Simnet{Router: router}
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		clientConn := n.NewEndpoint(addrClient, settings)
		serverConn := n.NewEndpoint(addrServer, settings)
		require.NoError(t, n.Start())
		defer n.Close()
		defer clientConn.Close()
		defer serverConn.Close()
		qc := getQuicConfig(&quic.Config{
			InitialStreamReceiveWindow:     window,
			MaxStreamReceiveWindow:         16 * window,
			InitialConnectionReceiveWindow: 16 * window,
			MaxConnectionReceiveWindow:     16 * window,
			CongestionControl:              quic.CongestionControlBBR,
			AckFrequency:                   quiclinkAcks,
		})
		ln, err := quic.Listen(serverConn, getTLSConfig(), qc)
		require.NoError(t, err)
		defer ln.Close()
		type end struct {
			n   int64
			err error
			at  time.Time
		}
		done := make(chan end, 1)
		go func() {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				done <- end{err: err}
				return
			}
			str, err := conn.AcceptStream(context.Background())
			if err != nil {
				done <- end{err: err}
				return
			}
			n, err := io.Copy(io.Discard, str)
			done <- end{n, err, time.Now()}
			conn.CloseWithError(0, "")
		}()
		conn, err := quic.Dial(context.Background(), clientConn, serverConn.LocalAddr(), getTLSClientConfig(), qc)
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		str, err := conn.OpenStream()
		require.NoError(t, err)
		router.mu.Lock()
		router.loss = loss // the handshake is not this test's subject
		router.mu.Unlock()
		tick := time.NewTicker(every)
		defer tick.Stop()
		for range ticks {
			_, err := str.Write(make([]byte, trickle/ticks))
			require.NoError(t, err)
			<-tick.C
		}
		start := time.Now()
		_, err = str.Write(make([]byte, bulk))
		require.NoError(t, err)
		require.NoError(t, str.Close())
		e := <-done
		require.NoError(t, e.err)
		require.Equal(t, int64(trickle+bulk), e.n)
		took := e.at.Sub(start)
		t.Logf("16 MiB in %v (%.1f Mbit/s of %.0f); congestion window %.2f MB", took, bulk*8/took.Seconds()/1e6, rate/1e6, float64(conn.ConnectionStats().CongestionWindow)/1e6)
		require.LessOrEqual(t, took, limit, "16 MiB after a slow start of the source")
	})
}

// TestBulkOnFullPath: the other side of TestBulkAfterSlowSource. A sender
// with enough to send, writing 32 KiB at a time, on a 20 Mbit/s path of
// 150 ms round trip whose queue holds 30 ms: BBR's STARTUP ends when the
// path gives no more, and the transfer loses about 2 % of its packets to
// the queue. A stream has no send buffer, so such a sender has nothing to
// send for an instant between any two Writes: a BBR that takes those
// instants for an application's limit keeps STARTUP's pacing gain on the
// full path and loses 31 % of its packets.
func TestBulkOnFullPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			rate   = 20e6
			rtt    = 150 * time.Millisecond
			queue  = 30 * time.Millisecond
			size   = 24 << 20
			chunk  = 32 << 10
			window = 16 << 20
		)
		addrClient := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}
		addrServer := &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
		router := &reorderRouter{to: addrServer, rate: rate, queue: queue, rng: rand.New(rand.NewPCG(1, 2))}
		n := &simnet.Simnet{Router: router}
		settings := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		clientConn := n.NewEndpoint(addrClient, settings)
		serverConn := n.NewEndpoint(addrServer, settings)
		require.NoError(t, n.Start())
		defer n.Close()
		defer clientConn.Close()
		defer serverConn.Close()
		qc := getQuicConfig(&quic.Config{
			InitialStreamReceiveWindow:     window,
			MaxStreamReceiveWindow:         window,
			InitialConnectionReceiveWindow: window,
			MaxConnectionReceiveWindow:     window,
			CongestionControl:              quic.CongestionControlBBR,
			AckFrequency:                   quiclinkAcks,
		})
		ln, err := quic.Listen(serverConn, getTLSConfig(), qc)
		require.NoError(t, err)
		defer ln.Close()
		type end struct {
			n   int64
			err error
			at  time.Time
		}
		done := make(chan end, 1)
		go func() {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				done <- end{err: err}
				return
			}
			str, err := conn.AcceptStream(context.Background())
			if err != nil {
				done <- end{err: err}
				return
			}
			n, err := io.Copy(io.Discard, str)
			done <- end{n, err, time.Now()}
			conn.CloseWithError(0, "")
		}()
		conn, err := quic.Dial(context.Background(), clientConn, serverConn.LocalAddr(), getTLSClientConfig(), qc)
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")
		str, err := conn.OpenStream()
		require.NoError(t, err)
		start := time.Now()
		buf := make([]byte, chunk)
		for range size / chunk {
			_, err := str.Write(buf)
			require.NoError(t, err)
		}
		require.NoError(t, str.Close())
		e := <-done
		require.NoError(t, e.err)
		require.Equal(t, int64(size), e.n)
		st := conn.ConnectionStats()
		got := float64(size*8) / e.at.Sub(start).Seconds()
		lost := float64(st.PacketsLost) / float64(st.PacketsSent)
		t.Logf("%.1f Mbit/s of %.0f, %.2f%% of %d packets lost", got/1e6, rate/1e6, 100*lost, st.PacketsSent)
		require.Less(t, lost, 0.05, "packets lost on a full path")
		require.GreaterOrEqual(t, got, 0.8*rate)
	})
}
