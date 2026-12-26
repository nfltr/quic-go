package ackhandler

import "github.com/nfltr/quic-go/internal/protocol"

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
// smaller, and none smaller than one acknowledged and sent later: a smaller
// path MTU would explain all of it. More than blackHoleThreshold suspicious
// bursts are a black hole.
//
// Unlike quinn, a packet number that was never sent does not end a burst
// (the caller knows): otherwise one outage of a few thousand packets is
// several bursts, and the probes lost with it are bursts of their own.
type mtuBlackHole struct {
	suspicious []protocol.ByteCount // the smallest packet of each suspicious burst

	// The burst being collected; burstSmallest is 0 if there is none.
	burstLatest   protocol.PacketNumber
	burstSmallest protocol.ByteCount

	// ackedSize is the size of the largest packet acknowledged that was sent
	// after every suspicious burst, at least protocol.MinInitialPacketSize;
	// ackedLatest is the packet that showed it.
	ackedSize   protocol.ByteCount
	ackedLatest protocol.PacketNumber
}

func newMTUBlackHole() mtuBlackHole {
	return mtuBlackHole{
		ackedSize:   protocol.MinInitialPacketSize,
		ackedLatest: protocol.InvalidPacketNumber,
	}
}

// ProbeAcked: a path MTU probe arrived. It is larger than all packets
// before it, so no earlier loss was one of size.
func (b *mtuBlackHole) ProbeAcked(pn protocol.PacketNumber, size protocol.ByteCount) {
	b.suspicious = b.suspicious[:0]
	b.ackedSize = size
	b.ackedLatest = pn
}

func (b *mtuBlackHole) Acked(pn protocol.PacketNumber, size protocol.ByteCount) {
	switch {
	case size < b.ackedSize:
	case size == b.ackedSize:
		b.ackedLatest = max(b.ackedLatest, pn)
	default:
		b.ackedSize = size
		b.ackedLatest = pn
		n := 0
		for _, smallest := range b.suspicious {
			if smallest > size {
				b.suspicious[n] = smallest
				n++
			}
		}
		b.suspicious = b.suspicious[:n]
	}
}

// Lost is called in ascending packet number order, for every lost packet
// that is no MTU probe. next says that no packet was sent between the one
// Lost was last called with and this one.
func (b *mtuBlackHole) Lost(pn protocol.PacketNumber, size protocol.ByteCount, next bool) {
	if b.burstSmallest != 0 && !next {
		b.endBurst()
	}
	b.burstLatest = pn
	if b.burstSmallest == 0 || size < b.burstSmallest {
		b.burstSmallest = size
	}
}

// Detected ends the current burst and says if the path is a black hole for
// packets of the size in use. It starts anew once it said so.
func (b *mtuBlackHole) Detected() bool {
	b.endBurst()
	if len(b.suspicious) <= blackHoleThreshold {
		return false
	}
	*b = newMTUBlackHole()
	return true
}

func (b *mtuBlackHole) endBurst() {
	latest, smallest := b.burstLatest, b.burstSmallest
	b.burstSmallest = 0
	if smallest <= protocol.MinInitialPacketSize || latest < b.ackedLatest && smallest <= b.ackedSize {
		return
	}
	// What was acknowledged was sent before this burst: it no longer says
	// that the path carries that size.
	if latest > b.ackedLatest {
		b.ackedSize = protocol.MinInitialPacketSize
	}
	if len(b.suspicious) <= blackHoleThreshold {
		b.suspicious = append(b.suspicious, smallest)
	}
}
