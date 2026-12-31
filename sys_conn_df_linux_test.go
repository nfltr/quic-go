//go:build linux

package quic

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/require"
)

// The kernel ignores ICMP Packet Too Large messages for the socket: with
// IP_PMTUDISC_DO anyone who can send one makes it refuse the connection's
// packets (CVE-2024-53259).
func TestDFIgnoresICMPPacketTooLarge(t *testing.T) {
	for _, tc := range []struct {
		network, addr      string
		level, opt, expect int
	}{
		{"udp4", "127.0.0.1:0", unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE},
		{"udp6", "[::1]:0", unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE},
	} {
		t.Run(tc.network, func(t *testing.T) {
			c, err := net.ListenPacket(tc.network, tc.addr)
			if err != nil && tc.network == "udp6" {
				t.Skipf("no IPv6: %v", err)
			}
			require.NoError(t, err)
			defer c.Close()
			rawConn, err := c.(*net.UDPConn).SyscallConn()
			require.NoError(t, err)
			df, err := setDF(rawConn)
			require.NoError(t, err)
			require.True(t, df)
			var got int
			var serr error
			require.NoError(t, rawConn.Control(func(fd uintptr) {
				got, serr = unix.GetsockoptInt(int(fd), tc.level, tc.opt)
			}))
			require.NoError(t, serr)
			require.Equal(t, tc.expect, got)
		})
	}
}
