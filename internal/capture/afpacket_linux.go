//go:build linux

package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Live capture on Linux uses an AF_PACKET socket: a raw socket that receives
// every frame seen by an interface, link-layer header included. It is what
// libpcap uses underneath, but here we talk to the kernel directly with the
// standard library's syscall package (no cgo, no external libraries).
//
// Opening it requires the CAP_NET_RAW capability, which in practice means
// running as root (sudo).

const (
	// ETH_P_ALL asks for frames of every EtherType.
	ethPAll = 0x0003

	// readTimeout bounds how long a single recvfrom can block, so that the
	// capture loop notices a cancelled context (Ctrl+C) promptly.
	readTimeout = 250 * time.Millisecond

	// bufferLen is large enough for any frame, including the "super frames"
	// that segmentation offload (GRO/TSO) can deliver, up to 64 KiB.
	bufferLen = 65536 + 256
)

// htons converts a 16-bit value from host to network (big-endian) byte order.
// The socket API expects the protocol number in network order.
func htons(v uint16) uint16 { return v<<8 | v>>8 }

// LiveSource captures frames from a network interface.
type LiveSource struct {
	fd  int
	buf []byte
}

// OpenLive opens an AF_PACKET socket bound to the named interface.
func OpenLive(ifaceName string) (*LiveSource, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
	}

	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			return nil, fmt.Errorf("opening raw socket: %w (live capture needs root: try sudo)", err)
		}
		return nil, fmt.Errorf("opening raw socket: %w", err)
	}

	// Without bind, the socket would receive frames from every interface.
	addr := &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: iface.Index}
	if err := syscall.Bind(fd, addr); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("binding to %s: %w", ifaceName, err)
	}

	tv := syscall.NsecToTimeval(readTimeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("setting read timeout: %w", err)
	}

	return &LiveSource{fd: fd, buf: make([]byte, bufferLen)}, nil
}

// ReadFrame blocks until a frame arrives or ctx is cancelled.
func (s *LiveSource) ReadFrame(ctx context.Context) (Frame, error) {
	for {
		if err := ctx.Err(); err != nil {
			return Frame{}, err
		}
		n, _, err := syscall.Recvfrom(s.fd, s.buf, 0)
		if err != nil {
			// EAGAIN: the read timeout expired with no traffic.
			// EINTR: a signal interrupted the call. Both mean "try again".
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return Frame{}, fmt.Errorf("recvfrom: %w", err)
		}
		// Copy: s.buf is reused for the next read, but this frame travels on
		// to other goroutines that will read it later.
		data := make([]byte, n)
		copy(data, s.buf[:n])
		return Frame{Data: data, Timestamp: time.Now(), WireLen: n}, nil
	}
}

// Close closes the socket.
func (s *LiveSource) Close() error { return syscall.Close(s.fd) }
