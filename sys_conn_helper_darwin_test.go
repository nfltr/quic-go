//go:build darwin

package quic

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/stretchr/testify/require"
)

// macOS ignores the source address if the interface index is set.
func TestIPv4PktInfoHasNoInterfaceIndex(t *testing.T) {
	info := &packetInfo{addr: netip.AddrFrom4([4]byte{127, 0, 0, 2}), ifIndex: 5}
	msgs, err := unix.ParseSocketControlMessage(info.OOB())
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	require.Len(t, msgs[0].Data, 12)
	require.Zero(t, binary.NativeEndian.Uint32(msgs[0].Data))
	require.Equal(t, []byte{127, 0, 0, 2}, msgs[0].Data[4:8])
}
