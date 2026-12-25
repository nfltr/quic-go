package self_test

import (
	"context"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
	"github.com/nfltr/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

// jitterRouter is a link toward `to` of rate bytes/s behind a queue of
// queue bytes (tail drop), whose packets, both ways, take up to jitter
// longer each at random, in order, and are lost at loss.
type jitterRouter struct {
	simnet.PerfectRouter
	to     string
	rate   float64
	jitter time.Duration
	loss   float64
	queue  int

	mu      sync.Mutex
	rng     *rand.Rand
	free    time.Time
	last    map[string]time.Time
	waiting int
}

func (r *jitterRouter) SendPacket(p simnet.Packet) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	to, now := p.To.String(), time.Now()
	at := now
	if r.rng.Float64() < r.loss {
		return nil
	}
	if n := len(p.Data); to == r.to {
		if r.waiting+n > r.queue {
			return nil
		}
		r.waiting += n
		if r.free.After(at) {
			at = r.free
		}
		at = at.Add(time.Duration(float64(n) / r.rate * 1e9))
		r.free = at
		time.AfterFunc(at.Sub(now), func() { r.mu.Lock(); r.waiting -= n; r.mu.Unlock() })
	}
	if r.jitter > 0 {
		at = at.Add(time.Duration(r.rng.Int64N(int64(r.jitter))))
	}
	if l := r.last[to]; !at.After(l) {
		at = l.Add(time.Nanosecond)
	}
	r.last[to] = at
	time.AfterFunc(at.Sub(now), func() { r.PerfectRouter.SendPacket(p) })
	return nil
}

// jitterRun is the rate in MB/s of one BBR upload of size bytes over a
// jitterRouter, with the windows and ACK rate peerlink/quiclink gives a
// direct path.
func jitterRun(t *testing.T, seed uint64, rtt, jitter time.Duration, loss, rate float64, queue, size int) (mbs float64) {
	synctest.Test(t, func(t *testing.T) {
		a, b := &net.UDPAddr{IP: net.ParseIP("1.0.0.1"), Port: 9001}, &net.UDPAddr{IP: net.ParseIP("1.0.0.2"), Port: 9002}
		r := &jitterRouter{to: b.String(), rate: rate, jitter: jitter, loss: loss, queue: queue, rng: rand.New(rand.NewPCG(seed, 1)), last: map[string]time.Time{}}
		n := &simnet.Simnet{Router: r}
		set := simnet.NodeBiDiLinkSettings{Latency: rtt / 2}
		cc, sc := n.NewEndpoint(a, set), n.NewEndpoint(b, set)
		require.NoError(t, n.Start())
		defer n.Close()
		defer cc.Close()
		defer sc.Close()
		const w = 16 << 20
		qc := &quic.Config{InitialStreamReceiveWindow: w, MaxStreamReceiveWindow: 4 * w, InitialConnectionReceiveWindow: 16 * w, MaxConnectionReceiveWindow: 16 * w,
			CongestionControl: quic.CongestionControlBBR, AckFrequency: &quic.AckFrequency{AckElicitingThreshold: 9, ReorderingThreshold: 10}}
		ln, err := quic.Listen(sc, getTLSConfig(), qc)
		require.NoError(t, err)
		defer ln.Close()
		done := make(chan time.Time, 1)
		go func() {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			s, err := c.AcceptStream(context.Background())
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, s)
			done <- time.Now()
			c.CloseWithError(0, "")
		}()
		c, err := quic.Dial(t.Context(), cc, sc.LocalAddr(), getTLSClientConfig(), qc)
		require.NoError(t, err)
		defer c.CloseWithError(0, "")
		s, err := c.OpenStream()
		require.NoError(t, err)
		start := time.Now()
		_, err = s.Write(make([]byte, size))
		require.NoError(t, err)
		require.NoError(t, s.Close())
		mbs = float64(size) / (<-done).Sub(start).Seconds() / 1e6
	})
	return
}

// TestBulkUploadOnJitteryPath: a wireless path can answer in 3 ms at best and,
// while its radio is shared or dozes, mostly far later. BBR sizes its window
// by the shortest round trip, so such a path's rate is the window's, not the
// link's, unless the window also allows for the ACKs that come late and
// together, from the start: without that allowance STARTUP takes the first
// flat rounds for the link's rate and stays there (4 to 6 MB/s of 40, on a
// link of 80 as well). The mean of eight seeds: one run varies twofold.
func TestBulkUploadOnJitteryPath(t *testing.T) {
	const seeds = 8
	for _, tc := range []struct {
		name string
		loss float64
	}{{"no loss", 0}, {"0.5 % loss", 0.005}} {
		t.Run(tc.name, func(t *testing.T) {
			var sum float64
			for seed := range uint64(seeds) {
				sum += jitterRun(t, seed+1, 3*time.Millisecond, 27*time.Millisecond, tc.loss, 40e6, 1<<20, 48<<20)
			}
			t.Logf("%.1f MB/s of 40", sum/seeds)
			require.Greater(t, sum/seeds, 15.0, "MB/s, the mean of the seeds")
		})
	}
}

// TestBulkUploadOnJitteryPathNeverStalls: the shortest round trip of such a
// path is one lucky sample, drawn again every ten seconds. The window must
// not depend on the draw: with a shortest one below half the usual round trip
// the window kept the rate down, the rate the bandwidth estimate, and that
// the window, to a third of the link until the next draw. The slowest seed.
func TestBulkUploadOnJitteryPathNeverStalls(t *testing.T) {
	slowest := 50.0
	for seed := range uint64(4) {
		slowest = min(slowest, jitterRun(t, seed+1, 3*time.Millisecond, 27*time.Millisecond, 0, 50e6, 11<<20, 600<<20))
	}
	t.Logf("%.1f MB/s of 50", slowest)
	require.Greater(t, slowest, 40.0, "MB/s, the slowest seed")
}
