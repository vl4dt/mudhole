// Package tcpprobe measures latency using TCP connection establishment.
//
// TCP timing needs no privileges, works on every platform, and reflects the
// path that most application traffic (including game login, matchmaking and
// store traffic) actually takes. It is used as an independent cross-check
// against ICMP: if ICMP reports spikes that TCP does not, the spikes are
// probably an artifact of routers deprioritising ICMP rather than real
// latency affecting the user.
package tcpprobe

import (
	"net"
	"time"
)

// Prober dials a fixed endpoint and reports connect latency.
type Prober struct {
	Addr    string
	timeout time.Duration
}

// New returns a Prober for addr (host:port) using the given dial timeout.
func New(addr string, timeout time.Duration) *Prober {
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	return &Prober{Addr: addr, timeout: timeout}
}

// Measure performs one TCP handshake and returns how long it took to connect.
func (p *Prober) Measure() (time.Duration, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", p.Addr, p.timeout)
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(start)
	_ = conn.Close()
	return elapsed, nil
}
