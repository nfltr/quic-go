package self_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
	"github.com/nfltr/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

// A client opens streams while the handshake of an accepted 0-RTT connection
// is still running: the server's transport parameters arrive meanwhile. The
// streams opened first are never written to, so nothing orders them with the
// arrival, and the race detector sees an unsynchronized access in every run.
func Test0RTTOpenStreamsDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rtt = 20 * time.Millisecond
		clientConn, serverConn, closeFn := newSimnetLinkWithRouter(t, rtt, &simnet.PerfectRouter{})
		defer closeFn(t)

		conf := func() *quic.Config {
			return getQuicConfig(&quic.Config{Allow0RTT: true, EnableDatagrams: true, EnableStreamResetPartialDelivery: true})
		}
		tr := &quic.Transport{Conn: serverConn}
		defer tr.Close()
		ln, err := tr.ListenEarly(getTLSConfig(), conf())
		require.NoError(t, err)
		defer ln.Close()
		clientTLSConf := dialAndReceiveTicket(t, ln, clientConn, nil)

		clientTr := &quic.Transport{Conn: clientConn}
		defer clientTr.Close()
		conn, err := clientTr.DialEarly(context.Background(), ln.Addr(), clientTLSConf, conf())
		require.NoError(t, err)
		defer conn.CloseWithError(0, "")

		errs := make(chan error, 3)
		during := func(f func() error) {
			go func() {
				for range 2 * rtt / time.Millisecond { // before, at and after the arrival
					if err := f(); err != nil {
						errs <- err
						return
					}
					time.Sleep(time.Millisecond)
				}
				errs <- nil
			}()
		}
		during(func() error { _, err := conn.OpenStream(); return err })
		during(func() error { _, err := conn.OpenUniStream(); return err })
		during(func() error { conn.ConnectionState(); return nil })
		select {
		case <-conn.HandshakeComplete():
			t.Fatal("the handshake was over before a stream was opened")
		default:
		}
		for range 3 {
			require.NoError(t, <-errs)
		}
		<-conn.HandshakeComplete()
		require.True(t, conn.ConnectionState().Used0RTT)
	})
}
