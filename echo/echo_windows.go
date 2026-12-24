//go:build windows

// Package echo provides unprivileged, microsecond-resolution ICMP echo on Windows.
//
// Windows gives ordinary users access to ICMP through the ICMP helper API
// (IcmpSendEcho from iphlpapi.dll) without requiring Administrator or raw
// socket privileges. The kernel-reported RTT is only millisecond resolution,
// so we additionally measure wall-clock time around the blocking call, which
// yields microsecond resolution at the cost of including syscall overhead
// (tens of microseconds) and any local scheduler delay.
//
// We record both numbers. Comparing them is diagnostically useful: when the
// clock-measured RTT is far larger than the kernel-reported RTT, the delay
// happened on this machine (scheduling, DPC, driver) rather than on the wire.
package echo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modiphlpapi         = syscall.NewLazyDLL("iphlpapi.dll")
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modiphlpapi.NewProc("IcmpSendEcho")
)

// ipOptionInformation mirrors the Win32 IP_OPTION_INFORMATION structure.
type ipOptionInformation struct {
	Ttl         uint8
	Tos         uint8
	Flags       uint8
	OptionsSize uint8
	OptionsData uintptr
}

// icmpEchoReply mirrors the Win32 ICMP_ECHO_REPLY structure on 64-bit Windows.
type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	Options       ipOptionInformation
}

const (
	ipSuccess     = 0
	ipReqTimedOut = 11010
)

// ErrTimeout indicates that no echo reply arrived before the deadline.
var ErrTimeout = errors.New("timeout")

// Handle is a single ICMP endpoint. Handles are not safe for concurrent use,
// so callers should create one per probing goroutine.
type Handle struct {
	h    uintptr
	req  [32]byte
	mu   sync.Mutex
	once sync.Once
}

// Open allocates an ICMP handle.
func Open() (*Handle, error) {
	r, _, err := procIcmpCreateFile.Call()
	if r == 0 || r == uintptr(syscall.InvalidHandle) {
		return nil, fmt.Errorf("IcmpCreateFile: %w", err)
	}
	h := &Handle{h: r}
	for i := range h.req {
		h.req[i] = byte(i)
	}
	return h, nil
}

// Close releases the handle. It is safe to call more than once.
func (h *Handle) Close() {
	h.once.Do(func() {
		if h.h != 0 {
			procIcmpCloseHandle.Call(h.h)
			h.h = 0
		}
	})
}

// SendEcho sends one ICMP echo request and returns the measured round trip.
//
// The returned duration is wall-clock measured and therefore microsecond
// resolution. kernelMS is Windows' own opinion of the RTT in whole
// milliseconds; it is 0 when the kernel believes the trip took under 1ms.
func (h *Handle) SendEcho(ip net.IP, timeout time.Duration) (rtt time.Duration, kernelMS uint32, err error) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, 0, errors.New("only IPv4 is supported")
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.h == 0 {
		return 0, 0, errors.New("handle is closed")
	}

	dest := binary.LittleEndian.Uint32(v4)
	replySize := uint32(unsafe.Sizeof(icmpEchoReply{})) + uint32(len(h.req)) + 8
	buf := make([]byte, replySize)

	ms := timeout.Milliseconds()
	if ms < 1 {
		ms = 1
	}

	start := time.Now()
	r, _, _ := procIcmpSendEcho.Call(
		h.h,
		uintptr(dest),
		uintptr(unsafe.Pointer(&h.req[0])),
		uintptr(len(h.req)),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(replySize),
		uintptr(ms),
	)
	elapsed := time.Since(start)

	if r == 0 {
		return 0, 0, ErrTimeout
	}

	rep := (*icmpEchoReply)(unsafe.Pointer(&buf[0]))
	switch rep.Status {
	case ipSuccess:
		return elapsed, rep.RoundTripTime, nil
	case ipReqTimedOut:
		return 0, 0, ErrTimeout
	default:
		return 0, 0, fmt.Errorf("icmp status %d", rep.Status)
	}
}

// Supported reports whether native ICMP probing is available in this build.
func Supported() bool { return true }
