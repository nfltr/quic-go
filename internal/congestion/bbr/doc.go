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
//   - New picks the standard profile and adds the ACK aggregation seen to the
//     window from STARTUP on (QUICHE's enable_ack_aggregation_during_startup),
//     not only after it. The conservative profile it replaces kept a path of
//     3 ms at best and mostly 10 times that (as Wi-Fi can be) at an eighth of
//     its rate (simulated: TestBulkUploadOnJitteryPath). On a bottleneck with a queue of
//     50 ms or more neither drops a packet; with one far below the path's
//     bandwidth-delay product this one drops 6 % where that dropped 4.6 %,
//     at the same rate.
//
// Select it with quic.Config.CongestionControl = quic.CongestionControlBBR.
package bbr
