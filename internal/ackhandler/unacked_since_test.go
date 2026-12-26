package ackhandler

import (
	"testing"
	"time"

	"github.com/nfltr/quic-go/internal/monotime"
	"github.com/nfltr/quic-go/internal/protocol"
	"github.com/nfltr/quic-go/internal/utils"
	"github.com/nfltr/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// TestUnackedSince: ConnectionStats.UnackedSince is the later of the last ACK
// of a new packet and the first packet sent after it, through any number of
// probe timeouts, and zero while nothing waits for its ACK.
func TestUnackedSince(t *testing.T) {
	stats := &utils.ConnectionStats{}
	sph := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), stats, true, false, nil,
		protocol.PerspectiveServer, nil, utils.DefaultLogger, Congestion{}).(*sentPacketHandler)
	sph.DropPackets(protocol.EncryptionInitial, monotime.Now())
	sph.DropPackets(protocol.EncryptionHandshake, monotime.Now())
	var packets packetTracker
	since := func() monotime.Time { return monotime.Time(stats.UnackedSince.Load()) }
	now := monotime.Now()
	send := func(frames []Frame, mtuProbe bool) protocol.PacketNumber {
		pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, frames, protocol.Encryption1RTT, protocol.ECNNon, 1000, mtuProbe, false)
		return pn
	}
	ping := func() []Frame { return []Frame{packets.NewPingFrame(0)} }
	ack := func(pns ...protocol.PacketNumber) {
		_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pns...)}, protocol.Encryption1RTT, now)
		require.NoError(t, err)
	}
	step := func() monotime.Time { now = now.Add(10 * time.Millisecond); return now }

	require.Zero(t, since())
	send(nil, false) // an ACK alone waits for nothing
	send(ping(), true)
	require.Zero(t, since(), "a path MTU probe counts")

	first := step()
	a := send(ping(), false)
	step()
	ackOnly := send(nil, false)
	b := send(ping(), false)
	require.Equal(t, first, since())

	acked := step()
	ack(a)
	require.Equal(t, acked, since(), "b still waits")
	step()
	ack(a)
	require.Equal(t, acked, since(), "an ACK of nothing new counts")

	step()
	ack(ackOnly)
	require.Equal(t, acked, since(), "an ACK of an ACK counts")

	// b is lost: probes, sent for ever, change nothing
	for range 5 {
		now = sph.GetLossDetectionTimeout()
		require.NoError(t, sph.OnLossDetectionTimeout(now))
		for sph.SendMode(now) == SendPTOAppData {
			sph.QueueProbePacket(protocol.PacketNumberSpaceAppData)
			b = send(ping(), false)
		}
	}
	require.Equal(t, acked, since(), "a probe counts as progress")

	step()
	ack(b)
	require.Zero(t, since())

	// c is lost by the loss timer alone, with nothing sent since
	step()
	send(ping(), false)
	now = now.Add(time.Millisecond)
	d := send(ping(), false)
	acked = step()
	ack(d)
	require.Equal(t, acked, since(), "c is not lost yet")
	now = sph.GetLossDetectionTimeout()
	require.NoError(t, sph.OnLossDetectionTimeout(now))
	require.Zero(t, since())
	again := step()
	send(ping(), false)
	require.Equal(t, again, since())
}
