package self_test

import (
	"context"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
	"github.com/nfltr/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

// sharedQueue is one link for every connection, both ways: a FIFO of limit
// packets drained at rate bytes/s, then delay; packets are lost at loss.
type sharedQueue struct {
	simnet.PerfectRouter
	rate, loss float64
	limit      int
	delay      time.Duration

	mu     sync.Mutex
	rng    *rand.Rand
	free   time.Time
	queued int
}

func (q *sharedQueue) SendPacket(p simnet.Packet) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.rng.Float64() < q.loss || q.queued >= q.limit {
		return nil
	}
	now := time.Now()
	if q.free.Before(now) {
		q.free = now
	}
	q.free = q.free.Add(time.Duration(float64(len(p.Data)) / q.rate * 1e9))
	q.queued++
	time.AfterFunc(q.free.Add(q.delay).Sub(now), func() {
		q.mu.Lock()
		q.queued--
		q.mu.Unlock()
		q.PerfectRouter.SendPacket(p)
	})
	return nil
}

// slowest10s is, for each of two transfers of 20 MiB started within a second
// of each other, the MB/s of its slowest ten seconds. Each crosses three
// connections in a row (a sender, two relays, a receiver), and all six share
// a queue of 10 MB/s and 4000 packets, with 60 ms and 3 % loss.
func slowest10s(t *testing.T, seed uint64) (slowest []float64) {
	synctest.Test(t, func(t *testing.T) {
		const transfers, hops, size, w = 2, 3, 20 << 20, 16 << 20
		rng := rand.New(rand.NewPCG(seed, 2))
		q := &sharedQueue{rate: 10e6, loss: 0.03, limit: 4000, delay: 30 * time.Millisecond, rng: rand.New(rand.NewPCG(seed, 1))}
		n := &simnet.Simnet{Router: q}
		var ends []net.PacketConn
		for i := range transfers * hops * 2 {
			ends = append(ends, n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, byte(i+1)), Port: 9000}, simnet.NodeBiDiLinkSettings{}))
		}
		require.NoError(t, n.Start())
		defer n.Close()
		for _, e := range ends {
			defer e.Close()
		}
		qc := &quic.Config{InitialStreamReceiveWindow: w, MaxStreamReceiveWindow: w, InitialConnectionReceiveWindow: 2 * w, MaxConnectionReceiveWindow: 2 * w,
			CongestionControl: quic.CongestionControlBBR, AckFrequency: &quic.AckFrequency{AckElicitingThreshold: 9, ReorderingThreshold: 10}}
		slowest = make([]float64, transfers)
		var wg sync.WaitGroup
		for i := range transfers {
			delay := time.Duration(rng.Int64N(int64(time.Second)))
			wg.Go(func() {
				time.Sleep(delay)
				in := io.LimitReader(zeroReader{}, size)
				for h := range hops {
					at := 2 * (i*hops + h)
					ln, err := quic.Listen(ends[at+1], getTLSConfig(), qc)
					require.NoError(t, err)
					defer ln.Close()
					c, err := quic.Dial(context.Background(), ends[at], ends[at+1].LocalAddr(), getTLSClientConfig(), qc)
					require.NoError(t, err)
					defer c.CloseWithError(0, "")
					out, err := c.OpenStream()
					require.NoError(t, err)
					go func(in io.Reader) { _, _ = io.Copy(out, in); _ = out.Close() }(in)
					sc, err := ln.Accept(context.Background())
					require.NoError(t, err)
					defer sc.CloseWithError(0, "")
					in, err = sc.AcceptStream(context.Background())
					require.NoError(t, err)
				}
				type mark struct {
					at  time.Time
					got int
				}
				var marks []mark // of the last ten seconds
				slow, got, buf := 1e9, 0, make([]byte, 64<<10)
				for {
					k, err := in.Read(buf)
					got += k
					now := time.Now()
					for len(marks) > 0 && now.Sub(marks[0].at) >= 10*time.Second {
						slow = min(slow, float64(got-marks[0].got)/now.Sub(marks[0].at).Seconds()/1e6)
						marks = marks[1:]
					}
					marks = append(marks, mark{now, got})
					if err != nil {
						break
					}
				}
				slowest[i] = slow
			})
		}
		wg.Wait()
	})
	return
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { return len(b), nil }

// TestSharesOfOneQueueKeepMoving: of the transfers of slowest10s, 19 in 20
// keep half of their even part of the link (1.67 MB/s each) in
// every ten seconds. A steep STARTUP and a DRAIN without an end took that
// 5th percentile from 0.8 MB/s to 0.5, at the same median.
func TestSharesOfOneQueueKeepMoving(t *testing.T) {
	const seeds = 60
	var mu sync.Mutex
	var slowest []float64
	t.Run("seeds", func(t *testing.T) {
		for seed := range uint64(seeds) {
			t.Run(strconv.FormatUint(seed+1, 10), func(t *testing.T) {
				t.Parallel()
				s := slowest10s(t, seed+1)
				mu.Lock()
				defer mu.Unlock()
				slowest = append(slowest, s...)
			})
		}
	})
	slices.Sort(slowest)
	p5 := slowest[len(slowest)/20]
	t.Logf("slowest ten seconds: %.2f MB/s at the least, %.2f 5th percentile, %.2f median", slowest[0], p5, slowest[len(slowest)/2])
	require.Greater(t, p5, 0.7, "MB/s, the 5th percentile")
}
