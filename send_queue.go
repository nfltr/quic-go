package quic

import (
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/nfltr/quic-go/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN)
	SendProbe(*packetBuffer, net.Addr, packetInfo)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *packetBuffer
	gsoSize uint16
	ecn     protocol.ECN
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // runStopped when Close() is called
	runStopped  chan struct{} // runStopped when the run loop returns
	available   chan struct{}
	conn        sendConn

	// pending counts packets handed to Run and not yet written: Send
	// writes inline only when it is zero, so packets leave in order.
	pending atomic.Int32
	inline  func(p []byte, ecn protocol.ECN) bool // nil: never inline
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 8

func newSendQueue(conn sendConn) sender {
	h := &sendQueue{
		conn:        conn,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
	}
	if c, ok := conn.(*sconn); ok {
		h.inline = c.tryWrite
	}
	return h
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
//
// nfltr fork: with nothing queued or being written, a single packet (no
// GSO) is first tried inline, in one sendmsg that never blocks
// (sconn.tryWrite, darwin only); a packet it did not send goes to the
// queue as before.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	if h.inline != nil && gsoSize == 0 && h.pending.Load() == 0 && h.inline(p.Data, ecn) {
		p.Release()
		return
	}
	h.pending.Add(1)
	select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn}:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
		h.pending.Add(-1)
	default:
		panic("sendQueue.Send would have blocked")
	}
}

func (h *sendQueue) SendProbe(p *packetBuffer, addr net.Addr, info packetInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	var shouldClose bool
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-h.closeCalled:
			h.closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			if err := h.writeWaiting(e); err != nil {
				// This additional check enables:
				// 1. Checking for "datagram too large" message from the kernel, as such,
				// 2. Path MTU discovery,and
				// 3. Eventual detection of loss PingFrame.
				// A path that is briefly gone (isSendPathErr) is packet loss too.
				if !isSendMsgSizeErr(err) && !isSendPathErr(err) {
					return err
				}
			}
			e.buf.Release()
			h.pending.Add(-1)
			select {
			case h.available <- struct{}{}:
			default:
			}
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}

// isSendPathErr reports a send that failed because the path is gone for now
// (the host's address or route changed: a NAT rebinding, Wi-Fi to cellular,
// an interface going down). The packet is lost; loss recovery resends it once
// the path is back (from a new address the peer validates), and the idle
// timeout ends the connection if it never is.
func isSendPathErr(err error) bool {
	for _, e := range sendPathErrs {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// noBufferTries is how many times, a millisecond apart, a packet is sent
// again to a full interface queue (0.15 s was the longest seen full, with a
// flood over Wi-Fi).
const noBufferTries = 200

// writeWaiting (nfltr fork) is conn.Write that waits while the interface's
// queue is full: macOS and iOS do not block such a send, they refuse it
// (ENOBUFS), as a burst over Wi-Fi meets every few seconds. The queue behind
// it fills meanwhile, which holds the connection back. A queue that stays
// full loses the packet, as a queue in the network would. As an error it
// ended the connection, without a word to the peer.
func (h *sendQueue) writeWaiting(e queueEntry) error {
	for try := 0; ; try++ {
		err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn)
		if !errors.Is(err, noBufferErr) {
			return err
		}
		if try == noBufferTries {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
}
