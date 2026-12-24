// Package runner executes a latency measurement session and exposes its
// progress to any front end: the CLI, the desktop app, or a future remote
// dashboard. It owns no presentation logic.
package runner

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/vl4dt/mudhole/analyze"
	"github.com/vl4dt/mudhole/echo"
	"github.com/vl4dt/mudhole/tcpprobe"
)

// Target is one rung of the ladder.
type Target struct {
	Name string
	Host string
	IP   net.IP
}

// The session keeps a bounded history so a process left running for days does
// not grow without limit. At the default 200ms interval across six rungs this
// holds a little over three hours of samples, which is far more than the
// episode analysis needs.
const (
	maxSamples = 400_000
	trimBatch  = 5_000
)

// Config describes a measurement session.
type Config struct {
	Targets    []Target
	Interval   time.Duration
	Duration   time.Duration // zero means "until stopped"
	SpikeFloor time.Duration
	TCPTargets []string
}

// Status is a point-in-time view of a session.
type Status struct {
	Running     bool
	Started     time.Time
	Ended       time.Time
	SampleCount int
	TargetCount int
	Method      string // "icmp" or "tcp"
	Error       string
}

// Session is a running or finished measurement.
type Session struct {
	cfg   Config
	order []analyze.Target

	mu      sync.RWMutex
	samples []analyze.Sample
	tcp     map[string][]float64
	done    bool
	errMsg  string
	method  string
	started time.Time
	ended   time.Time

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// Start resolves targets and begins measuring in the background.
func Start(parent context.Context, cfg Config) (*Session, error) {
	if len(cfg.Targets) == 0 {
		return nil, fmt.Errorf("no targets given")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 200 * time.Millisecond
	}
	if cfg.SpikeFloor <= 0 {
		cfg.SpikeFloor = 25 * time.Millisecond
	}

	order := make([]analyze.Target, 0, len(cfg.Targets))
	for i := range cfg.Targets {
		ip, err := Resolve(cfg.Targets[i].Host)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): %w", cfg.Targets[i].Name, cfg.Targets[i].Host, err)
		}
		cfg.Targets[i].IP = ip
		order = append(order, analyze.Target{
			Name: cfg.Targets[i].Name,
			Kind: analyze.Classify(cfg.Targets[i].Name),
		})
	}

	ctx, cancel := context.WithCancel(parent)
	s := &Session{
		cfg:     cfg,
		order:   order,
		tcp:     map[string][]float64{},
		started: time.Now(),
		cancel:  cancel,
	}

	for i := range cfg.Targets {
		t := cfg.Targets[i]
		s.wg.Add(1)
		go func(idx int, t Target) {
			defer s.wg.Done()
			s.measure(ctx, t, time.Duration(idx)*cfg.Interval/time.Duration(len(cfg.Targets)))
		}(i, t)
	}

	for _, addr := range cfg.TCPTargets {
		addr := addr
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.measureTCP(ctx, addr)
		}()
	}

	go func() {
		if cfg.Duration > 0 {
			timer := time.NewTimer(cfg.Duration)
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
				cancel()
			}
		}
		s.wg.Wait()
		s.mu.Lock()
		s.done = true
		s.ended = time.Now()
		s.mu.Unlock()
	}()

	return s, nil
}

func (s *Session) measure(ctx context.Context, t Target, offset time.Duration) {
	timeout := s.cfg.Interval
	if timeout < 50*time.Millisecond {
		timeout = 50 * time.Millisecond
	}
	if timeout > 900*time.Millisecond {
		timeout = 900 * time.Millisecond
	}

	// Native ICMP is the better probe, but several platforms refuse
	// unprivileged ping sockets. Falling back to a TCP handshake keeps the
	// ladder usable everywhere: it measures the same path and cannot be
	// deprioritised by a router.
	var prober *tcpprobe.Prober
	h, err := echo.Open()
	if err != nil {
		s.setMethod("tcp")
		prober = tcpprobe.New(net.JoinHostPort(t.IP.String(), "443"), timeout)
	} else {
		defer h.Close()
		s.setMethod("icmp")
	}

	next := time.Now().Add(offset)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if d := time.Until(next); d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		next = next.Add(s.cfg.Interval)

		smp := analyze.Sample{T: time.Now().UnixNano(), Target: t.Name}
		if prober != nil {
			d, err := prober.Measure()
			if err != nil {
				smp.RTT = -1
				smp.Err = err.Error()
			} else {
				smp.RTT = d.Microseconds()
			}
		} else {
			rtt, kern, err := h.SendEcho(t.IP, timeout)
			smp.KernelMS = kern
			if err != nil {
				smp.RTT = -1
				smp.Err = err.Error()
			} else {
				smp.RTT = rtt.Microseconds()
			}
		}
		s.mu.Lock()
		s.samples = append(s.samples, smp)
		// Keep memory bounded on a long run. Trimming shares the backing array
		// and moves the tail down, so it costs one memmove per 5000 samples
		// rather than a reallocation per probe.
		if len(s.samples) > maxSamples+trimBatch {
			s.samples = append(s.samples[:0], s.samples[trimBatch:]...)
		}
		s.mu.Unlock()
	}
}

func (s *Session) measureTCP(ctx context.Context, addr string) {
	p := newTCPProber(addr, 700*time.Millisecond)
	next := time.Now().Add(2 * s.cfg.Interval)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if d := time.Until(next); d > 0 {
			timer := time.NewTimer(d)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		next = next.Add(s.cfg.Interval)

		d, err := p.Measure()
		s.mu.Lock()
		if err != nil {
			s.tcp[addr] = append(s.tcp[addr], -1)
		} else {
			s.tcp[addr] = append(s.tcp[addr], float64(d.Microseconds())/1000.0)
		}
		s.mu.Unlock()
	}
}

func (s *Session) setError(msg string) {
	s.mu.Lock()
	s.errMsg = msg
	s.mu.Unlock()
}

// setMethod records how the ladder is being measured. The first successful
// measurement decides the label.
func (s *Session) setMethod(m string) {
	s.mu.Lock()
	if s.method == "" {
		s.method = m
	}
	s.mu.Unlock()
}

// Stop ends the session early. Safe to call more than once.
func (s *Session) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
}

// Status returns the current state.
func (s *Session) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Status{
		Running:     !s.done,
		Started:     s.started,
		Ended:       s.ended,
		SampleCount: len(s.samples),
		TargetCount: len(s.cfg.Targets),
		Method:      s.method,
		Error:       s.errMsg,
	}
}

// SamplesTail returns only the samples newer than the given unix-nanosecond
// cutoff. A live UI redraws several times a second and only ever needs the
// visible window, so copying the whole run each tick would allocate megabytes
// per second for data that is immediately discarded. On a diagnostics tool
// that allocation is not free: it shows up as GC work inside the process that
// is supposed to be measuring scheduling delay.
func (s *Session) SamplesTail(cutoff int64) []analyze.Sample {
	s.mu.RLock()
	defer s.mu.RUnlock()

	idx := 0
	for i := len(s.samples) - 1; i >= 0; i-- {
		if s.samples[i].T < cutoff {
			idx = i + 1
			break
		}
	}
	if idx >= len(s.samples) {
		return nil
	}
	out := make([]analyze.Sample, len(s.samples)-idx)
	copy(out, s.samples[idx:])
	return out
}

// TCPSince returns TCP cross-check samples keyed by address.
func (s *Session) TCP() map[string][]float64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string][]float64, len(s.tcp))
	for k, v := range s.tcp {
		cp := make([]float64, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}

// Report analyses everything measured so far.
func (s *Session) Report() *analyze.Report {
	s.mu.RLock()
	samples := make([]analyze.Sample, len(s.samples))
	copy(samples, s.samples)
	s.mu.RUnlock()

	return analyze.Build(samples, s.order, analyze.Options{
		SpikeFloor: s.cfg.SpikeFloor,
		MinEpisode: 1,
	})
}

// TargetNames returns the configured names in ladder order.
func (s *Session) TargetNames() []string {
	out := make([]string, 0, len(s.cfg.Targets))
	for _, t := range s.cfg.Targets {
		out = append(out, t.Name)
	}
	return out
}

// Resolve turns a host or address into an IPv4 address.
func Resolve(host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
		return nil, fmt.Errorf("%s is not an IPv4 address", host)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4, nil
		}
	}
	return nil, fmt.Errorf("no IPv4 address for %s", host)
}
