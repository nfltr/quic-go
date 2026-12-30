package quic

import (
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go/internal/protocol"
	"github.com/nfltr/quic-go/internal/testdata"
	"github.com/nfltr/quic-go/testutils/simnet"

	"github.com/stretchr/testify/require"
)

// gsoConn is a socket that takes batches (GSO), one write for each. An
// interface that loses them all (lose) says nothing: no error, and single
// packets arrive.
type gsoConn struct {
	net.PacketConn
	rawConn
	lose    atomic.Bool
	batches atomic.Int64
}

func newGSOConn(c net.PacketConn) *gsoConn {
	return &gsoConn{PacketConn: c, rawConn: &basicConn{PacketConn: c, size: protocol.MaxPacketBufferSize}}
}

func (c *gsoConn) capabilities() connCapabilities    { return connCapabilities{GSO: true, DF: true} }
func (c *gsoConn) LocalAddr() net.Addr               { return c.PacketConn.LocalAddr() }
func (c *gsoConn) SetReadDeadline(t time.Time) error { return c.PacketConn.SetReadDeadline(t) }
func (c *gsoConn) Close() error                      { return c.PacketConn.Close() }

func (c *gsoConn) WritePacket(b []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) (int, error) {
	if gsoSize == 0 || len(b) <= int(gsoSize) {
		return c.rawConn.WritePacket(b, addr, oob, 0, ecn)
	}
	c.batches.Add(1)
	if c.lose.Load() {
		return len(b), nil
	}
	n := len(b)
	for len(b) > 0 {
		l := min(len(b), int(gsoSize))
		if _, err := c.rawConn.WritePacket(b[:l], addr, oob, 0, ecn); err != nil {
			return 0, err
		}
		b = b[l:]
	}
	return n, nil
}

// TestBatchesThatVanish: an interface takes the batches and sends none of
// them, from some time on. The connection stops batching and goes on;
// without that only the loss probes arrive, two packets each probe timeout.
// A path that is down for a while keeps its batches.
func TestBatchesThatVanish(t *testing.T) {
	const size = 4 << 20 // of each half
	for _, tc := range []struct {
		name   string
		outage bool
	}{{"batches", false}, {"everything, for 3 s", true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var down atomic.Bool
				n := &simnet.Simnet{Router: &downRouter{down: &down}}
				link := simnet.NodeBiDiLinkSettings{Latency: 10 * time.Millisecond}
				client := newGSOConn(n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 1), Port: 9001}, link))
				server := n.NewEndpoint(&net.UDPAddr{IP: net.IPv4(1, 0, 0, 2), Port: 9002}, link)
				require.NoError(t, n.Start())
				defer n.Close()
				defer client.Close()
				defer server.Close()

				conf := &Config{MaxStreamReceiveWindow: 1 << 20, MaxConnectionReceiveWindow: 1 << 20, KeepAlivePeriod: time.Second, MaxIdleTimeout: 10 * time.Second}
				serverTLS := testdata.GetTLSConfig()
				serverTLS.NextProtos = []string{"test"}
				ln, err := Listen(server, serverTLS, conf)
				require.NoError(t, err)
				defer ln.Close()
				conn, err := Dial(t.Context(), client, ln.Addr(), &tls.Config{ServerName: "localhost", RootCAs: testdata.GetRootCA(), Time: certTime, NextProtos: []string{"test"}}, conf)
				require.NoError(t, err)
				defer conn.CloseWithError(0, "")
				peer, err := ln.Accept(t.Context())
				require.NoError(t, err)
				defer peer.CloseWithError(0, "")
				out, err := conn.OpenUniStream()
				require.NoError(t, err)
				half := make([]byte, size)
				read := make(chan error, 2)
				go func() {
					in, err := peer.AcceptUniStream(t.Context())
					for range 2 {
						if err == nil {
							_, err = io.CopyN(io.Discard, in, size)
						}
						read <- err
					}
				}()

				_, err = out.Write(half)
				require.NoError(t, err)
				require.NoError(t, <-read)
				require.NotZero(t, client.batches.Load())

				if tc.outage {
					down.Store(true)
					time.AfterFunc(3*time.Second, func() { down.Store(false) })
				} else {
					client.lose.Store(true)
				}
				start := time.Now()
				time.AfterFunc(time.Minute, func() { conn.CloseWithError(1, "too slow") })
				go func() { _, _ = out.Write(half) }()
				require.NoError(t, <-read, "the second half")
				t.Logf("the second half took %v", time.Since(start))
				require.Less(t, time.Since(start), 10*time.Second)
				if tc.outage {
					before := client.batches.Load()
					go func() { _, _ = out.Write(half[:size/4]) }()
					time.Sleep(5 * time.Second)
					require.Greater(t, client.batches.Load(), before, "an outage turned batches off")
				}
			})
		})
	}
}

// certTime is a time the test certificate is valid at: the bubble starts in 2000.
func certTime() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

// downRouter loses every packet while down.
type downRouter struct {
	simnet.PerfectRouter
	down *atomic.Bool
}

func (r *downRouter) SendPacket(p simnet.Packet) error {
	if r.down.Load() {
		return nil
	}
	return r.PerfectRouter.SendPacket(p)
}
