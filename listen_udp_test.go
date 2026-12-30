package quic

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// On macOS the system gives a dual-stack socket a port that another
// program's IPv4 socket holds, and the answers over IPv4 go to that one.
func TestListenUDPTakesNoPortHeldOnIPv4(t *testing.T) {
	held := make(map[int]bool)
	for range 500 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer c.Close()
		held[c.LocalAddr().(*net.UDPAddr).Port] = true
	}
	for range 300 {
		c, err := ListenUDP(0)
		require.NoError(t, err)
		require.False(t, held[c.LocalAddr().(*net.UDPAddr).Port], "the port is held by another socket")
		require.NoError(t, c.Close())
	}
}
