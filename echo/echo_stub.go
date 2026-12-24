//go:build !windows && !linux && !darwin

// Package echo provides unprivileged ICMP echo. This build target has no
// implementation yet; use TCP probing (-tcp) instead, which works everywhere.
package echo

import (
	"errors"
	"net"
	"time"
)

// ErrTimeout indicates that no echo reply arrived before the deadline.
var ErrTimeout = errors.New("timeout")

// ErrUnsupported is returned on platforms without a native ICMP backend.
var ErrUnsupported = errors.New("native ICMP probing is only implemented on Windows in this build")

// Handle is a placeholder on unsupported platforms.
type Handle struct{}

// Open always fails on this build target.
func Open() (*Handle, error) { return nil, ErrUnsupported }

// Close is a no-op.
func (h *Handle) Close() {}

// SendEcho always fails on this build target.
func (h *Handle) SendEcho(net.IP, time.Duration) (time.Duration, uint32, error) {
	return 0, 0, ErrUnsupported
}

// Supported reports whether native ICMP probing is available in this build.
func Supported() bool { return false }
