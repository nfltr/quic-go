package ackhandler

import (
	"slices"

	"github.com/nfltr/quic-go/internal/protocol"
)

// blackHoleThreshold is how many suspicious loss bursts a path may have
// before it counts as one that stopped carrying large packets.
const blackHoleThreshold = 3

// mtuBlackHole judges whether the losses of 1-RTT packets mean that the path
// no longer carries packets of the size it carried before: a route change, a
// tunnel on the way, with no ICMP message to say so (RFC 8899 section 4.3,
// RFC 9000 section 14.3). It is quinn's BlackHoleDetector
// (quinn-proto/src/connection/mtud.rs, MIT or Apache-2.0): a heuristic over
// the order packets were sent in, their sizes, and which were lost.
//
// Packets lost next to each other are one burst, most likely lost for one
// reason. A burst is suspicious if it holds no packet of the minimum size or
// smaller, and every packet sent after it that arrived is smaller than all of
// it: a smaller path MTU would explain that. More than blackHoleThreshold
// suspicious bursts are a black hole.
//
// Two things differ from quinn. A packet number that was never sent does not
// end a burst (the caller knows): otherwise one outage of a few thousand
// packets is several bursts, and the probes lost with it are bursts of their
// own. And it knows the largest packet that arrived after each burst, not only
// after the last one: an ACK often reports several bursts at once, and packets
// a few bytes smaller than the largest before them then prove just as well that
// the path carries them.
type mtuBlackHole struct {
	suspicious []sizedPacket // the last packet number and smallest size of each suspicious burst

	// The burst being collected; its size is 0 if there is none.
	burst sizedPacket

	// acked holds the packets acknowledged that no later one of the same size
	// or larger outdoes: packet numbers ascend, sizes descend. Packets of the
	// minimum size or smaller are left out, so there are few.
	acked []sizedPacket
}

type sizedPacket struct {
	pn   protocol.PacketNumber
	size protocol.ByteCount
}

// Acked: a packet arrived, be it a path MTU probe or not.
func (b *mtuBlackHole) Acked(pn protocol.PacketNumber, size protocol.ByteCount) {
	if size <= protocol.MinInitialPacketSize {
		return
	}
	p := sizedPacket{pn: pn, size: size}
	b.suspicious = slices.DeleteFunc(b.suspicious, func(burst sizedPacket) bool { return p.clears(burst) })

	next := len(b.acked) // the first one sent after p
	for next > 0 && b.acked[next-1].pn > pn {
		next--
	}
	if next < len(b.acked) && b.acked[next].size >= size {
		return
	}
	first := next // the first one p outdoes
	for first > 0 && b.acked[first-1].size <= size {
		first--
	}
	b.acked = slices.Replace(b.acked, first, next, p)
}

// clears says if p, which arrived, shows that the size of its packets is not
// why the burst was lost.
func (p sizedPacket) clears(burst sizedPacket) bool {
	return p.pn > burst.pn && p.size >= burst.size
}

// Lost is called in ascending packet number order, for every lost packet
// that is no MTU probe. next says that no packet was sent between the one
// Lost was last called with and this one.
func (b *mtuBlackHole) Lost(pn protocol.PacketNumber, size protocol.ByteCount, next bool) {
	if b.burst.size != 0 && !next {
		b.endBurst()
	}
	b.burst.pn = pn
	if b.burst.size == 0 || size < b.burst.size {
		b.burst.size = size
	}
}

// Detected ends the current burst and says if the path is a black hole for
// packets of the size in use. It starts anew once it said so.
func (b *mtuBlackHole) Detected() bool {
	b.endBurst()
	if len(b.suspicious) <= blackHoleThreshold {
		return false
	}
	*b = mtuBlackHole{}
	return true
}

func (b *mtuBlackHole) endBurst() {
	burst := b.burst
	b.burst.size = 0 // Lost still needs the packet number
	if burst.size <= protocol.MinInitialPacketSize || len(b.suspicious) > blackHoleThreshold {
		return
	}
	for _, p := range b.acked {
		if p.clears(burst) {
			return
		}
	}
	b.suspicious = append(b.suspicious, burst)
}
