package ackhandler

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/nfltr/quic-go/internal/monotime"
	"github.com/nfltr/quic-go/internal/protocol"
	"github.com/nfltr/quic-go/internal/utils"
	"github.com/nfltr/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// The cases of quinn's BlackHoleDetector tests, and the unsent packet number.
func TestMTUBlackHoleDetector(t *testing.T) {
	const bursts = blackHoleThreshold + 1
	type pn = protocol.PacketNumber

	// lose loses n bursts of the given sizes from packet number first on,
	// one packet number acknowledged after each.
	lose := func(b *mtuBlackHole, first pn, n int, sizes ...protocol.ByteCount) pn {
		for range n {
			for i, size := range sizes {
				b.Lost(first, size, i > 0)
				first++
			}
			first++
		}
		return first
	}

	t.Run("larger than what arrives", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(100, 1300)
		next := lose(&b, 0, bursts-1, 1400)
		require.False(t, b.Detected())
		lose(&b, next, 1, 1400)
		require.True(t, b.Detected())
		require.False(t, b.Detected(), "it starts anew")
	})

	t.Run("a larger one sent later arrived", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(100, 1500)
		lose(&b, 0, bursts, 1400)
		require.False(t, b.Detected())
	})

	t.Run("a larger one sent earlier arrived", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(0, 1500)
		lose(&b, 1, bursts, 1400)
		require.True(t, b.Detected())
	})

	t.Run("a burst counts by its smallest packet", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(100, 1400)
		lose(&b, 0, bursts, 1500, 1300)
		require.False(t, b.Detected())
	})

	t.Run("a burst with a packet of the minimum size", func(t *testing.T) {
		b := mtuBlackHole{}
		lose(&b, 0, bursts, 1500, protocol.MinInitialPacketSize)
		require.False(t, b.Detected())
	})

	t.Run("a burst counts once", func(t *testing.T) {
		b := mtuBlackHole{}
		next := lose(&b, 0, bursts-1, 1500, 1500, 1500)
		require.False(t, b.Detected())
		lose(&b, next, 1, 1500)
		require.True(t, b.Detected())
	})

	t.Run("other losses between", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(100, 1400)
		for i := range bursts {
			lose(&b, pn(4*i), 1, 1500)
			lose(&b, pn(4*i+2), 1, 1300)
		}
		require.True(t, b.Detected())
	})

	t.Run("full size arrives between bulk losses", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(0, 1400)
		b.Acked(100, 1400)
		next := lose(&b, 1, bursts, 1400)
		require.False(t, b.Detected())
		require.Less(t, next, pn(100))
		lose(&b, 101, bursts, 1400)
		require.True(t, b.Detected())
	})

	t.Run("what arrives later clears", func(t *testing.T) {
		b := mtuBlackHole{}
		next := lose(&b, 0, bursts-1, 1400)
		require.False(t, b.Detected())
		b.Acked(next, 1400)
		lose(&b, next+1, 1, 1400)
		require.False(t, b.Detected())
	})

	t.Run("a little smaller than an earlier one", func(t *testing.T) {
		b := mtuBlackHole{}
		b.Acked(0, 1452)
		// One ACK reports all of these, and four losses between them.
		for i := range pn(bursts + 1) {
			b.Acked(2*i+2, 1440)
		}
		lose(&b, 1, bursts, 1440)
		require.False(t, b.Detected())
		lose(&b, 2*bursts+3, bursts, 1440)
		require.True(t, b.Detected(), "nothing sent after these arrived")
	})

	t.Run("sent before the loss, acknowledged after it", func(t *testing.T) {
		b := mtuBlackHole{}
		lose(&b, 10, bursts-1, 1400)
		require.False(t, b.Detected())
		b.Acked(5, 1400)
		lose(&b, 20, 1, 1400)
		require.True(t, b.Detected())
	})

	t.Run("an MTU probe that arrives clears", func(t *testing.T) {
		b := mtuBlackHole{}
		next := lose(&b, 0, bursts-1, 1400)
		require.False(t, b.Detected())
		b.Acked(next, 1450)
		lose(&b, next+1, 1, 1400)
		require.False(t, b.Detected())
	})
}

// TestSentPacketHandlerMTUBlackHole: what the sent packet handler tells the
// detector. Packets lost together are one burst also where a packet number
// was skipped between them, and a lost MTU probe says nothing.
func TestSentPacketHandlerMTUBlackHole(t *testing.T) {
	const large, small = 1400, 100
	for _, c := range []struct {
		name  string
		apart bool // a small packet arrives between the bursts, else a number is skipped
		probe bool // the large packets are MTU probes
		want  int
	}{
		{"bursts", true, false, 1},
		{"one burst with skipped numbers", false, false, 0},
		{"lost MTU probes", true, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			sph := NewSentPacketHandler(0, large, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil,
				protocol.PerspectiveServer, nil, utils.DefaultLogger, Congestion{}).(*sentPacketHandler)
			calls := 0
			sph.SetOnBlackHole(func(monotime.Time) { calls++ })
			var packets packetTracker
			now := monotime.Now()
			send := func(size protocol.ByteCount, probe bool) protocol.PacketNumber {
				pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
				sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, size, probe, false)
				return pn
			}
			var arrived []protocol.PacketNumber
			for range blackHoleThreshold + 1 {
				send(large, c.probe)
				if c.apart {
					arrived = append(arrived, send(small, false))
				} else {
					sph.hist.SkippedPacket(sph.PopPacketNumber(protocol.PacketNumberSpaceAppData))
				}
			}
			now = now.Add(time.Second)
			arrived = append(arrived, send(small, false))
			now = now.Add(10 * time.Millisecond)
			_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(arrived...)}, protocol.Encryption1RTT, now)
			require.NoError(t, err)
			require.Equal(t, c.want, calls)
		})
	}
}

// TestMTUBlackHoleDetectorRandom checks the detector, whatever the order of
// ACKs, against its rule applied to a list of all that arrived.
func TestMTUBlackHoleDetectorRandom(t *testing.T) {
	const numPackets = 60
	rng := rand.New(rand.NewPCG(1, 2))
	detected := 0
	for range 20_000 {
		var b mtuBlackHole
		var arrived, bursts []sizedPacket
		sizes := make([]protocol.ByteCount, numPackets)
		for i := range sizes {
			sizes[i] = protocol.ByteCount(1190 + 5*rng.IntN(20))
		}
		for _, i := range rng.Perm(numPackets) {
			p := sizedPacket{pn: protocol.PacketNumber(i), size: sizes[i]}
			if rng.IntN(4) != 0 {
				b.Acked(p.pn, p.size)
				arrived = append(arrived, p)
				continue
			}
			b.Lost(p.pn, p.size, false)
			bursts = append(bursts, p)
			want := 0
			for _, burst := range bursts {
				if burst.size > protocol.MinInitialPacketSize &&
					!slices.ContainsFunc(arrived, func(p sizedPacket) bool { return p.pn > burst.pn && p.size >= burst.size }) {
					want++
				}
			}
			require.Equal(t, want > blackHoleThreshold, b.Detected())
			if want > blackHoleThreshold {
				detected++
				break
			}
		}
	}
	require.NotZero(t, detected)
}
