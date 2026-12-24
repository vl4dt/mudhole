//go:build linux || darwin

// Package echo provides unprivileged ICMP echo.
//
// On Linux and macOS an ICMP "ping" socket can be opened as a datagram socket
// (SOCK_DGRAM with IPPROTO_ICMP). The kernel then owns the identifier field
// and the checksum, and no root privileges are required. This is the same
// mechanism the unprivileged mode of iputils' ping uses.
//
// Where the operating system refuses that socket the package reports
// ErrUnsupported and callers fall back to TCP probing, which works everywhere.
package echo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

// ErrTimeout indicates that no echo reply arrived before the deadline.
var ErrTimeout = errors.New("timeout")

// ErrUnsupported is returned when this system does not permit unprivileged
// ICMP sockets.
var ErrUnsupported = errors.New("unprivileged ICMP sockets are not permitted on this system")

// Handle is one open ICMP socket. A handle must not be shared between
// goroutines; each measured target owns one.
type Handle struct {
	fd  int
	seq uint16

	mu   sync.Mutex
	send [8 + 16]byte
	recv [1500]byte
}

// Open creates an unprivileged ICMP socket.
func Open() (*Handle, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	return &Handle{fd: fd}, nil
}

// Close releases the socket.
func (h *Handle) Close() {
	if h.fd >= 0 {
		_ = syscall.Close(h.fd)
		h.fd = -1
	}
}

// SendEcho sends one echo request and waits for the matching reply.
//
// The second return value is the kernel's own opinion of the round trip in
// whole milliseconds. Unprivileged sockets do not expose it, so it is zero.
func (h *Handle) SendEcho(ip net.IP, timeout time.Duration) (time.Duration, uint32, error) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, 0, fmt.Errorf("%s is not an IPv4 address", ip)
	}
	if timeout <= 0 {
		timeout = time.Second
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	tv := syscall.NsecToTimeval(timeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(h.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return 0, 0, err
	}

	h.seq++
	seq := h.seq
	pkt := h.send[:]
	pkt[0] = 8 // echo request
	pkt[1] = 0
	pkt[2], pkt[3] = 0, 0
	binary.BigEndian.PutUint16(pkt[4:6], 0) // kernel fills the identifier
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	now := time.Now().UnixNano()
	binary.BigEndian.PutUint64(pkt[8:16], uint64(now))
	for i := 16; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	binary.BigEndian.PutUint16(pkt[2:4], checksum(pkt))

	var dst [4]byte
	copy(dst[:], v4)
	start := time.Now()
	if err := syscall.Sendto(h.fd, pkt, 0, &syscall.SockaddrInet4{Addr: dst}); err != nil {
		return 0, 0, err
	}

	deadline := start.Add(timeout)
	for {
		n, _, err := syscall.Recvfrom(h.fd, h.recv[:], 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) ||
				errors.Is(err, syscall.EINTR) {
				if time.Now().Before(deadline) && errors.Is(err, syscall.EINTR) {
					continue
				}
				return 0, 0, ErrTimeout
			}
			return 0, 0, err
		}
		rtt := time.Since(start)

		msg := h.recv[:n]
		// Some kernels hand back the IP header along with the ICMP message.
		if len(msg) >= 20 && msg[0]>>4 == 4 {
			ihl := int(msg[0]&0x0f) * 4
			if ihl < 20 || ihl > len(msg) {
				continue
			}
			msg = msg[ihl:]
		}
		if len(msg) < 8 {
			continue
		}
		switch msg[0] {
		case 0: // echo reply
			if binary.BigEndian.Uint16(msg[6:8]) != seq {
				continue
			}
			return rtt, 0, nil
		case 3, 11: // unreachable / time exceeded
			return 0, 0, fmt.Errorf("icmp unreachable (type %d)", msg[0])
		default:
			continue
		}
	}
}

// Supported reports whether native ICMP probing is available in this build.
func Supported() bool { return true }

// checksum computes the ICMP one's-complement checksum.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
