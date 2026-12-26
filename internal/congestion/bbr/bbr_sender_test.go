package bbr

import (
	"fmt"
	"testing"
	"time"

	"github.com/nfltr/quic-go/internal/congestion"
	"github.com/nfltr/quic-go/internal/monotime"
	"github.com/nfltr/quic-go/internal/protocol"
	"github.com/nfltr/quic-go/internal/utils"
	"github.com/stretchr/testify/require"
)

func TestSetMaxDatagramSizeRescalesPacketSizedWindows(t *testing.T) {
	const oldMaxDatagramSize = protocol.ByteCount(1000)
	const newMaxDatagramSize = protocol.ByteCount(1400)
	const initialCongestionWindowPackets = protocol.ByteCount(20)
	const maxCongestionWindowPackets = protocol.ByteCount(80)

	b := newBbrSender(
		DefaultClock{},
		oldMaxDatagramSize,
		initialCongestionWindowPackets*oldMaxDatagramSize,
		maxCongestionWindowPackets*oldMaxDatagramSize,
		ProfileStandard,
	)
	b.congestionWindow = b.initialCongestionWindow

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.initialCongestionWindow)
	require.Equal(t, maxCongestionWindowPackets*newMaxDatagramSize, b.maxCongestionWindow)
	require.Equal(t, minCongestionWindowPackets*newMaxDatagramSize, b.minCongestionWindow)
	require.Equal(t, initialCongestionWindowPackets*newMaxDatagramSize, b.congestionWindow)
}

func TestSetMaxDatagramSizeClampsCongestionWindow(t *testing.T) {
	const oldMaxDatagramSize = protocol.ByteCount(1000)
	const newMaxDatagramSize = protocol.ByteCount(1400)

	b := NewBbrSender(DefaultClock{}, oldMaxDatagramSize, ProfileStandard)
	b.congestionWindow = b.minCongestionWindow + oldMaxDatagramSize
	b.recoveryWindow = b.minCongestionWindow + oldMaxDatagramSize

	b.SetMaxDatagramSize(newMaxDatagramSize)

	require.Equal(t, b.minCongestionWindow, b.congestionWindow)
	require.Equal(t, b.minCongestionWindow, b.recoveryWindow)
}

func TestNewBbrSenderAppliesProfiles(t *testing.T) {
	testCases := []struct {
		name                                string
		profile                             Profile
		highGain                            float64
		highCwndGain                        float64
		congestionWindowGainConstant        float64
		numStartupRtts                      int64
		drainToTarget                       bool
		detectOvershooting                  bool
		bytesLostMultiplier                 uint8
		enableAckAggregationDuringStartup   bool
		expireAckAggregationInStartup       bool
		enableOverestimateAvoidance         bool
		reduceExtraAckedOnBandwidthIncrease bool
	}{
		{
			name:                         "standard",
			profile:                      ProfileStandard,
			highGain:                     defaultHighGain,
			highCwndGain:                 derivedHighCWNDGain,
			congestionWindowGainConstant: 2.0,
			numStartupRtts:               roundTripsWithoutGrowthBeforeExitingStartup,
			bytesLostMultiplier:          2,
		},
		{
			name:                                "conservative",
			profile:                             ProfileConservative,
			highGain:                            2.25,
			highCwndGain:                        1.75,
			congestionWindowGainConstant:        1.75,
			numStartupRtts:                      2,
			drainToTarget:                       true,
			detectOvershooting:                  true,
			bytesLostMultiplier:                 1,
			enableOverestimateAvoidance:         true,
			reduceExtraAckedOnBandwidthIncrease: true,
		},
		{
			name:                              "aggressive",
			profile:                           ProfileAggressive,
			highGain:                          3.0,
			highCwndGain:                      2.25,
			congestionWindowGainConstant:      2.5,
			numStartupRtts:                    4,
			bytesLostMultiplier:               2,
			enableAckAggregationDuringStartup: true,
			expireAckAggregationInStartup:     true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBbrSender(DefaultClock{}, protocol.InitialPacketSize, tc.profile)
			require.Equal(t, tc.profile, b.profile)
			require.Equal(t, tc.highGain, b.highGain)
			require.Equal(t, tc.highCwndGain, b.highCwndGain)
			require.Equal(t, tc.congestionWindowGainConstant, b.congestionWindowGainConstant)
			require.Equal(t, tc.numStartupRtts, b.numStartupRtts)
			require.Equal(t, tc.drainToTarget, b.drainToTarget)
			require.Equal(t, tc.detectOvershooting, b.detectOvershooting)
			require.Equal(t, tc.bytesLostMultiplier, b.bytesLostMultiplierWhileDetectingOvershooting)
			require.Equal(t, tc.enableAckAggregationDuringStartup, b.enableAckAggregationDuringStartup)
			require.Equal(t, tc.expireAckAggregationInStartup, b.expireAckAggregationInStartup)
			require.Equal(t, tc.enableOverestimateAvoidance, b.sampler.IsOverestimateAvoidanceEnabled())
			require.Equal(t, tc.reduceExtraAckedOnBandwidthIncrease, b.sampler.maxAckHeightTracker.reduceExtraAckedOnBandwidthIncrease)
			require.Equal(t, b.highGain, b.pacingGain)
			require.Equal(t, b.highCwndGain, b.congestionWindowGain)
		})
	}
}

func TestParseProfile(t *testing.T) {
	profile, err := ParseProfile("")
	require.NoError(t, err)
	require.Equal(t, ProfileStandard, profile)

	profile, err = ParseProfile("Aggressive")
	require.NoError(t, err)
	require.Equal(t, ProfileAggressive, profile)

	_, err = ParseProfile("turbo")
	require.EqualError(t, err, `unsupported BBR profile "turbo"`)
}

// fixedPath is a path of 150 ms round trip that carries rate bytes a second
// and loses one packet in lossEvery (none if 0), its receiver acknowledging
// every packet.
type fixedPath struct {
	rate      int
	lossEvery int
	// lost, if set, is the times at which it loses three packets in four
	// besides.
	lost func(time.Duration) bool
	// queue, if set, is for how long other senders' packets hold up this
	// one's at each time.
	queue func(time.Duration) time.Duration
	// app is how many packets the application hands the sender at each time
	// since the start (a multiple of 100 µs); nil: all it can send.
	app func(time.Duration) int
	// window is the most bytes in flight the peer's flow control lets
	// through at each time; nil: no limit.
	window func(time.Duration) protocol.ByteCount
	// each is called after each step of 100 µs.
	each func(time.Duration, *bbrSender)
}

const fixedPathRTT = 150 * time.Millisecond

// run drives a sender on the path for d and returns it.
func (f fixedPath) run(t *testing.T, d time.Duration) *bbrSender {
	t.Helper()
	const (
		size = protocol.ByteCount(1200)
		step = 100 * time.Microsecond
	)
	rttStats := utils.NewRTTStats()
	b := NewBbrSender(DefaultClock{}, size, ProfileStandard)
	b.SetRTTStatsProvider(rttStats)
	type sent struct {
		pn    protocol.PacketNumber
		at    monotime.Time
		ackAt monotime.Time // or when it is declared lost
		lost  bool
	}
	var flying []sent
	var inFlight protocol.ByteCount
	var pn protocol.PacketNumber
	start := monotime.Now()
	linkFree := start // when the path has carried what it was given
	perPacket := time.Duration(int(size) * int(time.Second) / f.rate)
	backlog := 0
	for now := start; now.Sub(start) < d; now = now.Add(step) {
		at := now.Sub(start)
		for len(flying) > 0 && !flying[0].ackAt.After(now) {
			p := flying[0]
			flying = flying[1:]
			if p.lost {
				b.OnCongestionEventEx(inFlight, p.ackAt, nil, []congestion.LostPacketInfo{{PacketNumber: p.pn, BytesLost: size}}, p.pn+1)
			} else {
				rttStats.UpdateRTT(p.ackAt.Sub(p.at), 0)
				b.OnCongestionEventEx(inFlight, p.ackAt, []congestion.AckedPacketInfo{{PacketNumber: p.pn, BytesAcked: size, ReceivedTime: p.ackAt}}, nil, p.pn+1)
			}
			inFlight -= size
		}
		if f.app != nil {
			backlog += f.app(at)
		}
		for b.CanSend(inFlight) && (f.app == nil || backlog > 0) && (f.window == nil || inFlight+size <= f.window(at)) && !b.TimeUntilSend(inFlight).After(now) {
			backlog--
			inFlight += size
			b.OnPacketSent(now, inFlight, pn, size, true)
			if linkFree.Before(now) {
				linkFree = now
			}
			linkFree = linkFree.Add(perPacket)
			lost := f.lossEvery != 0 && int(pn)%f.lossEvery == f.lossEvery-1 || f.lost != nil && f.lost(at) && pn%4 != 0
			ackAt := linkFree.Add(fixedPathRTT)
			if f.queue != nil {
				ackAt = ackAt.Add(f.queue(at))
			}
			flying = append(flying, sent{pn, now, ackAt, lost})
			pn++
		}
		if f.each != nil {
			f.each(at, b)
		}
	}
	return b
}

// startups returns an each that notes when the sender enters and leaves
// STARTUP: the times at even places are entries, those at odd ones exits.
func startups(times *[]time.Duration) func(time.Duration, *bbrSender) {
	return func(at time.Duration, b *bbrSender) {
		if (len(*times)%2 == 1) != (b.mode == bbrModeStartup) {
			*times = append(*times, at)
		}
	}
}

// A sender that its peer's flow control holds leaves STARTUP as one that
// fills its congestion window does, and stays out of it: whatever its
// window is in bandwidth-delay products of the path, below one (the peer's
// window is then the limit, not the path) or above (the path is full, and
// STARTUP would pace at more than twice its rate for the whole transfer).
// It did not while only a round in which the congestion window held the
// sender counted: STARTUP's window is 1.75 products, and a peer's of 1.1 or
// 1.3 never lets the sender get there.
func TestFlowControlledSenderLeavesStartup(t *testing.T) {
	const rate = 12_500_000
	bdp := float64(rate) * fixedPathRTT.Seconds()
	for _, products := range []float64{0.5, 0.9, 1, 1.1, 1.3, 1.7, 2.5} {
		for _, lossEvery := range []int{0, 1000} {
			t.Run(fmt.Sprintf("%.1f products, one lost in %d", products, lossEvery), func(t *testing.T) {
				var times []time.Duration
				b := fixedPath{
					rate: rate, lossEvery: lossEvery,
					window: func(time.Duration) protocol.ByteCount { return protocol.ByteCount(products * bdp) },
					each:   startups(&times),
				}.run(t, 9*time.Second)
				require.Len(t, times, 2, "times it entered and left STARTUP: %v", times)
				require.Less(t, times[1], 4*time.Second, "in STARTUP for too long")
				require.InEpsilon(t, min(1, products)*rate, float64(b.bandwidthEstimate()/BytesPerSecond), 0.1)
				require.LessOrEqual(t, float64(b.PacingRate()), 1.25*float64(b.bandwidthEstimate())+1)
			})
		}
	}
}

// slowThenBulk is an application that hands over few until bulk, and all
// it can from then on.
func slowThenBulk(few func(time.Duration) int, bulk time.Duration) func(time.Duration) int {
	return func(at time.Duration) int {
		if at >= bulk {
			return 1000
		}
		return few(at)
	}
}

// What a sender held by its application found is the application's rate,
// not the path's: STARTUP ends meanwhile, but the bulk that follows
// starts it again, and is at the path's rate within 2.5 s (within 4 s where
// packets are lost). PROBE_BW alone grows the rate by a quarter every eight
// round trips: 0.2 MB/s became 1.2 MB/s in 10 s. This one is slow (200 kB/s,
// about one bandwidth-delay product of its own rate a round trip) or has
// 100 packets every 600 ms, which fill the window for a moment in rounds
// that it mostly idles through, on a path of 12.5 MB/s.
func TestBulkAfterSlowApplicationRestartsStartup(t *testing.T) {
	const rate = 12_500_000
	every := func(d time.Duration, packets int) func(time.Duration) int {
		return func(at time.Duration) int {
			if at%d == 0 {
				return packets
			}
			return 0
		}
	}
	for _, tc := range []struct {
		name      string
		few       func(time.Duration) int
		bulk      time.Duration
		lossEvery int
		within    time.Duration
	}{
		{"slow", every(6*time.Millisecond, 1), 2 * time.Second, 0, 2500 * time.Millisecond},
		{"slow for long", every(6*time.Millisecond, 1), 8 * time.Second, 0, 2500 * time.Millisecond},
		{"slow, one lost in 33", every(6*time.Millisecond, 1), 2 * time.Second, 33, 4 * time.Second},
		{"bursts", every(600*time.Millisecond, 100), 5 * time.Second, 0, 2500 * time.Millisecond},
		{"bursts, one lost in 33", every(600*time.Millisecond, 100), 5 * time.Second, 33, 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var times []time.Duration
			b := fixedPath{rate: rate, lossEvery: tc.lossEvery, app: slowThenBulk(tc.few, tc.bulk), each: startups(&times)}.run(t, tc.bulk+tc.within)
			t.Logf("entered and left STARTUP at %v", times)
			require.InEpsilon(t, rate, float64(b.bandwidthEstimate()/BytesPerSecond), 0.15)
		})
	}
}

// Losses that end STARTUP before three rounds without growth say little
// about the path: this one, of 12.5 MB/s, loses most packets for a moment
// of its first second, and STARTUP ends at a fraction of that rate. It
// starts again as soon as the bandwidth grows.
func TestStartupEndedByLossesRestarts(t *testing.T) {
	const rate = 12_500_000
	for _, from := range []time.Duration{200, 300, 400, 500} {
		from *= time.Millisecond
		t.Run(from.String(), func(t *testing.T) {
			var times []time.Duration
			b := fixedPath{
				rate: rate,
				lost: func(at time.Duration) bool { return at >= from && at < from+300*time.Millisecond },
				each: startups(&times),
			}.run(t, 4*time.Second)
			t.Logf("entered and left STARTUP at %v", times)
			require.InEpsilon(t, rate, float64(b.bandwidthEstimate()/BytesPerSecond), 0.15)
		})
	}
}

// A peer's window that opens lets the sender go on as an application with
// bulk to send does.
func TestOpenedFlowControlWindowRestartsStartup(t *testing.T) {
	const rate = 12_500_000
	bdp := float64(rate) * fixedPathRTT.Seconds()
	b := fixedPath{rate: rate, window: func(at time.Duration) protocol.ByteCount {
		if at < 3*time.Second {
			return protocol.ByteCount(bdp / 20)
		}
		return protocol.ByteCount(4 * bdp)
	}}.run(t, 5500*time.Millisecond)
	require.InEpsilon(t, rate, float64(b.bandwidthEstimate()/BytesPerSecond), 0.15)
}

// Bandwidth that grows while a queue stands on the path is a share of a full
// path, not room on it: STARTUP does not start again, then or later. It
// would take the queue from the connections that share it.
func TestStandingQueueProvesThePathFull(t *testing.T) {
	few := func(at time.Duration) int {
		if at%(6*time.Millisecond) == 0 {
			return 1
		}
		return 0
	}
	var times []time.Duration
	b := fixedPath{
		rate: 12_500_000,
		app:  slowThenBulk(few, 2*time.Second),
		queue: func(at time.Duration) time.Duration {
			if at < 1900*time.Millisecond {
				return 0
			}
			return fixedPathRTT / 2
		},
		each: startups(&times),
	}.run(t, 6*time.Second)
	require.Len(t, times, 2, "times it entered and left STARTUP: %v", times)
	require.Zero(t, b.unprovenBandwidth)
}

// Once STARTUP ended in rounds that the congestion window held, the path's
// bandwidth is proven, and a path that later carries more is PROBE_BW's to
// find: no second STARTUP floods the queue.
func TestProvenBandwidthNeverRestartsStartup(t *testing.T) {
	var times []time.Duration
	b := fixedPath{rate: 1_250_000, each: func(at time.Duration, b *bbrSender) {
		startups(&times)(at, b)
	}}.run(t, 9*time.Second)
	require.Len(t, times, 2)
	require.Zero(t, b.unprovenBandwidth)
}

// A sender with enough to send sits at its window, and leaves STARTUP
// once the path gives no more, at the path's rate: within 2.5 s on a path
// of 1.25 MB/s, and within 3 s on one of 12.5 MB/s, lossless or losing one
// packet in 100, 33 or 10.
func TestFullPathEndsStartup(t *testing.T) {
	b := fixedPath{rate: 1_250_000}.run(t, 2500*time.Millisecond)
	require.False(t, b.InSlowStart(), "a sender that fills its window on a full path stayed in STARTUP")
	require.True(t, b.isAtFullBandwidth)
	require.InDelta(t, 1_250_000, float64(b.bandwidthEstimate()/BytesPerSecond), 125_000)
	for _, lossEvery := range []int{0, 100, 33, 10} {
		b := fixedPath{rate: 12_500_000, lossEvery: lossEvery}.run(t, 3*time.Second)
		require.True(t, b.isAtFullBandwidth, "one lost in %d", lossEvery)
		require.InDelta(t, 12_500_000, float64(b.bandwidthEstimate()/BytesPerSecond), 1_300_000, "one lost in %d", lossEvery)
	}
}

// The pacing gain of STARTUP is above its window gain in every profile:
// a sender with enough to send then sits at its window, which is what
// tells a round that something else held.
func TestStartupPacesAboveItsWindow(t *testing.T) {
	for _, p := range []Profile{ProfileConservative, ProfileStandard, ProfileAggressive} {
		cfg := configForProfile(p)
		require.Greater(t, cfg.highGain, cfg.highCwndGain, string(p))
	}
}
