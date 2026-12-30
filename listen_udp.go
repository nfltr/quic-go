package quic

import (
	"net"
	"runtime"
)

// ListenUDP is a UDP socket for IPv4 and IPv6 on port, 0 any.
//
// macOS and iOS bind such a socket to a port that a socket of another program
// holds for IPv4 alone, whether the port was asked for or is any, and deliver
// what comes over IPv4 to that one: nothing tells ours, which hears no answer.
// So there the port is first taken for IPv4, which such a port refuses, and
// held until the socket has it.
func ListenUDP(port int) (*net.UDPConn, error) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "ios" {
		return net.ListenUDP("udp", &net.UDPAddr{Port: port})
	}
	for tries := 0; ; tries++ {
		held, err := net.ListenUDP("udp4", &net.UDPAddr{Port: port})
		if err != nil {
			return nil, err
		}
		c, err := net.ListenUDP("udp", &net.UDPAddr{Port: held.LocalAddr().(*net.UDPAddr).Port})
		held.Close()
		if err == nil || port != 0 || tries == 10 {
			return c, err
		}
		// a socket for IPv6 alone has the port: another
	}
}
