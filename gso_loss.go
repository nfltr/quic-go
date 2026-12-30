package quic

import (
	"github.com/nfltr/quic-go/internal/protocol"
	"github.com/nfltr/quic-go/internal/wire"
)

// gsoLossRounds is how many batches in a row have to vanish, each with a
// single packet sent after it acknowledged, before batches are given up.
const gsoLossRounds = 3

// gsoLoss (nfltr fork) notices an interface that takes batches (GSO) and
// loses them without a word: it watches one batch at a time. The kernel
// reports an error for some such interfaces (isGSOError), not for all, and
// the loss probes, single packets, keep the connection alive meanwhile.
type gsoLoss struct {
	off bool // batches are given up, for the rest of the connection

	sent        protocol.PacketNumber // the last short header packet put into a buffer
	first, last protocol.PacketNumber // the batch watched
	single      protocol.PacketNumber // the first packet sent alone after it, or invalid
	watching    bool
	rounds      int
}

// sentBuffer: the packets from first to l.sent went out in one write.
func (l *gsoLoss) sentBuffer(first protocol.PacketNumber) {
	if l.sent == first {
		l.sentAlone(first)
	} else if !l.watching {
		l.first, l.last, l.single, l.watching = first, l.sent, protocol.InvalidPacketNumber, true
	}
}

func (l *gsoLoss) sentAlone(pn protocol.PacketNumber) {
	if l.watching && l.single == protocol.InvalidPacketNumber {
		l.single = pn
	}
}

// acked judges the batch watched by an ACK of 1-RTT packets.
func (l *gsoLoss) acked(f *wire.AckFrame) {
	if !l.watching || l.off || f.LargestAcked() < l.first {
		return
	}
	for pn := l.first; pn <= l.last; pn++ {
		if f.AcksPacket(pn) {
			l.watching, l.rounds = false, 0
			return
		}
	}
	if f.LargestAcked() < l.last {
		return
	}
	l.watching = false // a packet of a later batch arrived: ordinary loss
	if l.single != protocol.InvalidPacketNumber && f.AcksPacket(l.single) {
		l.rounds++
		l.off = l.rounds == gsoLossRounds
	}
}
