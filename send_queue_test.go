package quic

import (
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go/internal/protocol"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func getPacketWithContents(b []byte) *packetBuffer {
	buf := getPacketBuffer()
	buf.Data = buf.Data[:len(b)]
	copy(buf.Data, b)
	return buf
}

func TestSendQueueSendOnePacket(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		written := make(chan struct{})
		c.EXPECT().Write([]byte("foobar"), uint16(10), protocol.ECT1).Do(
			func([]byte, uint16, protocol.ECN) error { close(written); return nil },
		)

		done := make(chan struct{})
		go func() {
			q.Run()
			close(done)
		}()

		q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1)
		synctest.Wait()

		select {
		case <-written:
		default:
			t.Fatal("write should have returned")
		}

		q.Close()
		synctest.Wait()

		select {
		case <-done:
		default:
			t.Fatal("Run should have returned")
		}
	})
}

func TestSendQueueBlocking(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		blockWrite := make(chan struct{})
		written := make(chan struct{}, 1)
		c.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Do(
			func([]byte, uint16, protocol.ECN) error {
				select {
				case written <- struct{}{}:
				default:
				}
				<-blockWrite
				return nil
			},
		).AnyTimes()

		done := make(chan struct{})
		go func() {
			q.Run()
			close(done)
		}()

		// +1, since one packet will be queued in the Write call
		for i := range sendQueueCapacity + 1 {
			require.False(t, q.WouldBlock())
			q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1)
			// make sure that the first packet is actually enqueued in the Write call
			if i == 0 {
				select {
				case <-written:
				case <-time.After(time.Second):
					t.Fatal("timeout")
				}
			}
		}
		require.True(t, q.WouldBlock())
		select {
		case <-q.Available():
			t.Fatal("should not be available")
		default:
		}
		require.Panics(t, func() { q.Send(getPacketWithContents([]byte("foobar")), 10, protocol.ECT1) })

		// allow one packet to be sent
		blockWrite <- struct{}{}
		select {
		case <-written:
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
		select {
		case <-q.Available():
			require.False(t, q.WouldBlock())
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}

		// when calling Close, all packets are first sent out
		closed := make(chan struct{})
		go func() {
			q.Close()
			close(closed)
		}()

		synctest.Wait()

		select {
		case <-closed:
			t.Fatal("Close should have blocked")
		default:
		}

		for range sendQueueCapacity {
			blockWrite <- struct{}{}
		}
		synctest.Wait()

		select {
		case <-closed:
		default:
			t.Fatal("Close should have returned")
		}
		select {
		case <-done:
		default:
			t.Fatal("Run should have returned")
		}
	})
}

func TestSendQueueWriteError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		q := newSendQueue(c)

		c.EXPECT().Write(gomock.Any(), gomock.Any(), gomock.Any()).Return(assert.AnError)
		q.Send(getPacketWithContents([]byte("foobar")), 6, protocol.ECNNon)

		errChan := make(chan error, 1)
		go func() { errChan <- q.Run() }()

		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, assert.AnError)
		default:
			t.Fatal("Run should have returned")
		}

		// further calls to Send should not block
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			for range 2 * sendQueueCapacity {
				q.Send(getPacketWithContents([]byte("raboof")), 6, protocol.ECNNon)
			}
		}()

		synctest.Wait()

		select {
		case <-sent:
		default:
			t.Fatal("Send should have returned")
		}
	})
}

// A path that is briefly gone (the host's address or route changes: Wi-Fi to
// cellular, a NAT rebinding, a container moved to another network) fails
// sendmsg with ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL or ENETDOWN. That is
// a lost packet, not a dead connection: the queue keeps running, loss
// recovery retransmits once the path is back, and the idle timeout ends a
// connection whose path never returns. Before, the first such error destroyed
// the connection (found by nfltr's network-faults harness, nat-rebind).
// A local firewall that drops the packet (iptables/nftables DROP in OUTPUT:
// a VPN kill switch, a partition) fails sendmsg with EPERM: lost too, once
// the connection has sent its first packet (found by the same harness over
// QUIC, partition-agent-5s: a 5 s drop destroyed the agent's connection
// silently, and the relay held its dead end for the 15 s dead-peer bound).
func TestSendQueueWriteErrorPathGone(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL, syscall.ENETDOWN, syscall.EPERM} {
		t.Run(errno.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mockCtrl := gomock.NewController(t)
				c := NewMockSendConn(mockCtrl)
				q := newSendQueue(c)

				written := make(chan struct{})
				gomock.InOrder(
					c.EXPECT().Write([]byte("foobar"), gomock.Any(), gomock.Any()).Return(&net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", errno)}),
					c.EXPECT().Write([]byte("raboof"), gomock.Any(), gomock.Any()).Do(func([]byte, uint16, protocol.ECN) error { close(written); return nil }),
				)
				errChan := make(chan error, 1)
				go func() { errChan <- q.Run() }()
				q.Send(getPacketWithContents([]byte("foobar")), 6, protocol.ECNNon)
				q.Send(getPacketWithContents([]byte("raboof")), 6, protocol.ECNNon)
				synctest.Wait()
				select {
				case err := <-errChan:
					t.Fatalf("Run returned %v; want it to keep sending", err)
				case <-written:
				}
				q.Close()
				require.NoError(t, <-errChan)
			})
		})
	}
}

// TestSendQueueNoBufferSpace: a full interface queue (ENOBUFS: a burst over
// Wi-Fi on macOS and iOS) holds the packet back until there is room, and a
// queue that stays full loses it; neither ends the connection.
func TestSendQueueNoBufferSpace(t *testing.T) {
	for _, tc := range []struct {
		name   string
		full   int // how many sends find the queue full
		writes int // of the first packet
	}{{"room after a moment", 150, 151}, {"no room", 1 << 30, noBufferTries + 1}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewMockSendConn(gomock.NewController(t))
				q := newSendQueue(c)
				full, writes := tc.full, 0
				c.EXPECT().Write([]byte("foo"), gomock.Any(), gomock.Any()).DoAndReturn(func([]byte, uint16, protocol.ECN) error {
					writes++
					if full--; full >= 0 {
						return &net.OpError{Op: "write", Err: os.NewSyscallError("sendmsg", noBufferErr)}
					}
					return nil
				}).AnyTimes()
				sent := false
				c.EXPECT().Write([]byte("bar"), gomock.Any(), gomock.Any()).Do(func([]byte, uint16, protocol.ECN) error { sent = true; return nil })
				done := make(chan error, 1)
				go func() { done <- q.Run() }()
				q.Send(getPacketWithContents([]byte("foo")), 10, protocol.ECNCE)
				q.Send(getPacketWithContents([]byte("bar")), 10, protocol.ECNCE)
				time.Sleep(time.Second)
				synctest.Wait()
				require.True(t, sent, "the packet after it is sent")
				require.Equal(t, tc.writes, writes)
				q.Close()
				require.NoError(t, <-done)
			})
		})
	}
}

func TestSendQueueSendProbe(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	c := NewMockSendConn(mockCtrl)
	q := newSendQueue(c)

	addr := &net.UDPAddr{IP: net.IPv4(42, 42, 42, 42), Port: 42}
	localAddr := netip.MustParseAddr("43.43.43.43")
	c.EXPECT().WriteTo([]byte("foobar"), addr, packetInfo{
		addr: localAddr,
	})
	q.SendProbe(getPacketWithContents([]byte("foobar")), addr, packetInfo{
		addr: localAddr,
	})
}
