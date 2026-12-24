package runner

import (
	"time"

	"github.com/vl4dt/mudhole/tcpprobe"
)

func newTCPProber(addr string, timeout time.Duration) *tcpprobe.Prober {
	return tcpprobe.New(addr, timeout)
}
