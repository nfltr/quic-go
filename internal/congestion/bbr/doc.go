// Package bbr is BBR (v1) congestion control: a port of Chromium QUICHE's
// BbrSender and BandwidthSampler (quic/core/congestion_control), taken from
// Hysteria (github.com/apernet/hysteria, core/internal/congestion/bbr at
// 7040c167, MIT, see LICENSE) with these changes for this fork:
//
//   - types are the fork's internal protocol types; the RTT stats are the
//     connection's *utils.RTTStats; golang.org/x/exp/constraints is spelled out;
//   - OnCongestionEventEx gets the sender's lowest outstanding packet number
//     to drop obsolete sampler state (Hysteria estimated it as the largest
//     acked - 2, which drops the samples of packets a reordering path acks late);
//   - only ack-eliciting packets are paced (as the cubic sender);
//   - STARTUP ends after three rounds without bandwidth growth whatever held
//     the sender, but starts again when it ended unproven (the application or
//     the peer's flow control held the sender in one of those rounds, or
//     losses ended it sooner) and the bandwidth then grows by a quarter with
//     no queue standing.
//     Hysteria's end was final, at the rate of an application that had little
//     to send at first, and its app-limited guess (less than one
//     bandwidth-delay product in flight at an ACK) kept a sender just under
//     that in STARTUP for good;
//   - New picks the standard profile, with the conservative one's gains in
//     STARTUP (2.25 and 1.75 for 2.885 and 2), and DRAIN ends after three
//     rounds at the latest. Several connections on one deep queue: a steeper
//     STARTUP gave the first of them the queue, and one that waits in DRAIN
//     for its bytes in flight to fall to its share waits for the others'
//     queue, at a third of its rate, while its bandwidth estimate runs out
//     (TestSharesOfOneQueueKeepMoving);
//   - the window is sized by the mean round trip of the connection's quiet
//     times (its first window, then each PROBE_RTT) where that is longer than
//     the shortest one. The shortest is one sample, and where the round trip
//     jitters a low one cut the rate to a third until the next PROBE_RTT
//     (TestBulkUploadOnJitteryPathNeverStalls). The smoothed round trip would
//     not do: it holds the queue, and connections sharing a deep one would
//     feed it. Pacing, STARTUP's end and PROBE_BW's drain keep the shortest.
//
// Select it with quic.Config.CongestionControl = quic.CongestionControlBBR.
package bbr
