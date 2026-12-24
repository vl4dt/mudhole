// Package loadtest measures bufferbloat and locates the queue responsible.
//
// A plain bufferbloat grade says that latency rises when the link is busy. It
// does not say whose buffer is filling. Comparing latency to the local gateway
// and to public anchors, both idle and while saturating the link, separates a
// queue inside the user's own network from one upstream of their router.
package loadtest

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vl4dt/mudhole/echo"
	"github.com/vl4dt/mudhole/stats"
)

const (
	// Cloudflare rejects __down requests at or above 100 MB with a 403, so use
	// a chunk that is comfortably accepted and refetch it in a loop.
	downloadURL = "https://speed.cloudflare.com/__down?bytes=50000000"
	uploadURL   = "https://speed.cloudflare.com/__up"
)

// Point is a vantage point to sample during the test.
type Point struct {
	Name  string
	IP    net.IP
	Local bool
}

// Options configures a run.
type Options struct {
	Idle    time.Duration
	Load    time.Duration
	Dir     string // "up", "down" or "both"
	Streams int

	// Phase, when set, is called as the run moves between stages so a UI can
	// show what is happening. It is called from the caller's goroutine.
	Phase func(string)
}

func notify(fn func(string), phase string) {
	if fn != nil {
		fn(phase)
	}
}

// Row is the per-vantage-point outcome.
type Row struct {
	Name     string  `json:"name"`
	Local    bool    `json:"local"`
	IdleP50  float64 `json:"idle_p50"`
	LoadP50  float64 `json:"load_p50"`
	Added    float64 `json:"added"`
	IdleP95  float64 `json:"idle_p95"`
	LoadP95  float64 `json:"load_p95"`
	AddedP95 float64 `json:"added_p95"`
	Loss     float64 `json:"loss"`
}

// Result is the full outcome of a run.
type Result struct {
	Rows     []Row    `json:"rows"`
	DownMbps float64  `json:"down_mbps"`
	UpMbps   float64  `json:"up_mbps"`
	Grade    string   `json:"grade"`
	Headline string   `json:"headline"`
	Notes    []string `json:"notes"`
	Upstream bool     `json:"upstream"`
	Error    string   `json:"error,omitempty"`
}

type counters struct {
	down atomic.Int64
	up   atomic.Int64

	mu      sync.Mutex
	lastErr string
}

func (c *counters) noteErr(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.lastErr = err.Error()
	c.mu.Unlock()
}

func (c *counters) errText() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastErr
}

type countWriter struct{ n *atomic.Int64 }

func (w countWriter) Write(p []byte) (int, error) {
	w.n.Add(int64(len(p)))
	return len(p), nil
}

// Run performs the idle and loaded phases and returns a graded result.
func Run(ctx context.Context, points []Point, opts Options) (res Result) {
	if len(points) == 0 {
		res.Error = "no vantage points given"
		return res
	}
	if opts.Idle <= 0 {
		opts.Idle = 6 * time.Second
	}
	if opts.Load <= 0 {
		opts.Load = 12 * time.Second
	}
	if opts.Streams <= 0 {
		opts.Streams = 4
	}
	if opts.Dir == "" {
		opts.Dir = "both"
	}

	notify(opts.Phase, "Measuring idle baseline")
	idle := sample(ctx, points, opts.Idle)

	loadCtx, cancel := context.WithTimeout(ctx, opts.Load)
	defer cancel()

	switch opts.Dir {
	case "up":
		notify(opts.Phase, "Saturating upload")
	case "down":
		notify(opts.Phase, "Saturating download")
	default:
		notify(opts.Phase, "Saturating upload and download")
	}

	var c counters
	start := time.Now()
	var wg sync.WaitGroup

	if opts.Dir == "up" || opts.Dir == "both" {
		for i := 0; i < opts.Streams; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); saturateUpload(loadCtx, &c) }()
		}
	}
	if opts.Dir == "down" || opts.Dir == "both" {
		for i := 0; i < opts.Streams; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); saturateDownload(loadCtx, &c) }()
		}
	}

	loaded := sample(ctx, points, opts.Load)
	cancel()
	wg.Wait()
	notify(opts.Phase, "Grading")

	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 1
	}
	res.DownMbps = float64(c.down.Load()) * 8 / elapsed / 1e6
	res.UpMbps = float64(c.up.Load()) * 8 / elapsed / 1e6

	var gwAdded, anchorAdded, anchorP95, worstLoss float64
	var haveAnchor bool
	for _, p := range points {
		i := clean(idle[p.Name])
		l := clean(loaded[p.Name])
		if len(i) == 0 || len(l) == 0 {
			continue
		}
		si, sl := stats.Sorted(i), stats.Sorted(l)
		r := Row{
			Name:    p.Name,
			Local:   p.Local,
			IdleP50: stats.Percentile(si, 0.50),
			LoadP50: stats.Percentile(sl, 0.50),
			IdleP95: stats.Percentile(si, 0.95),
			LoadP95: stats.Percentile(sl, 0.95),
			Loss:    lossPct(loaded[p.Name]),
		}
		r.Added = r.LoadP50 - r.IdleP50
		r.AddedP95 = r.LoadP95 - r.IdleP95
		res.Rows = append(res.Rows, r)

		if p.Local {
			if r.Added > gwAdded {
				gwAdded = r.Added
			}
			continue
		}
		if !haveAnchor || r.AddedP95 > anchorP95 {
			anchorP95 = r.AddedP95
			haveAnchor = true
		}
		if r.Added > anchorAdded {
			anchorAdded = r.Added
		}
		if r.Loss > worstLoss {
			worstLoss = r.Loss
		}
	}

	if !haveAnchor {
		res.Error = "not enough data to grade"
		return res
	}

	// Grade on the 95th percentile: a good median with a bad p95 is exactly
	// what ruins a game.
	switch {
	case anchorP95 < 30:
		res.Grade = "A"
	case anchorP95 < 60:
		res.Grade = "B"
	case anchorP95 < 200:
		res.Grade = "C"
	default:
		res.Grade = "D"
	}
	res.Headline = fmt.Sprintf("p95 latency rises %+.0fms under load (median %+.0fms)",
		anchorP95, anchorAdded)

	if worstLoss > 5 {
		res.Notes = append(res.Notes,
			fmt.Sprintf("%.0f%% of probes were lost under load, which also disrupts game traffic.", worstLoss))
	}

	switch {
	case gwAdded > 20:
		res.Notes = append(res.Notes,
			"The local gateway also slowed down, so part of the queue is inside your own network. "+
				"Suspect the host NIC, the switch, or your router's WAN queue before blaming the ISP.")
	case anchorP95 > 60:
		res.Upstream = true
		res.Notes = append(res.Notes,
			"The gateway stayed fast while external latency rose, so the queue is upstream of your router: "+
				"the ISP gateway, the access network, or a shared node. Shaping on your own router below the "+
				"real bottleneck rate is the fix you control; a router upgrade is not.")
	}
	if e := c.errText(); e != "" && res.DownMbps+res.UpMbps < 1 {
		res.Notes = append(res.Notes, "transfer error: "+e)
	}
	return res
}

func clean(v []float64) []float64 {
	out := make([]float64, 0, len(v))
	for _, x := range v {
		if x >= 0 {
			out = append(out, x)
		}
	}
	return out
}

func lossPct(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	var loss int
	for _, x := range v {
		if x < 0 {
			loss++
		}
	}
	return 100 * float64(loss) / float64(len(v))
}

// sample measures latency to every point until dur elapses.
func sample(ctx context.Context, points []Point, dur time.Duration) map[string][]float64 {
	out := map[string][]float64{}
	var mu sync.Mutex
	var wg sync.WaitGroup

	end := time.Now().Add(dur)
	for _, p := range points {
		wg.Add(1)
		go func(p Point) {
			defer wg.Done()
			h, err := echo.Open()
			if err != nil {
				return
			}
			defer h.Close()
			for time.Now().Before(end) {
				select {
				case <-ctx.Done():
					return
				default:
				}
				rtt, _, err := h.SendEcho(p.IP, 800*time.Millisecond)
				mu.Lock()
				if err != nil {
					out[p.Name] = append(out[p.Name], -1)
				} else {
					out[p.Name] = append(out[p.Name], float64(rtt.Microseconds())/1000.0)
				}
				mu.Unlock()
				time.Sleep(200 * time.Millisecond)
			}
		}(p)
	}
	wg.Wait()
	return out
}

func saturateDownload(ctx context.Context, c *counters) {
	tr := &http.Transport{
		MaxIdleConnsPerHost: 8,
		ForceAttemptHTTP2:   true,
	}
	client := &http.Client{Transport: tr}
	for {
		if ctx.Err() != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
		if err != nil {
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			c.noteErr(err)
			if ctx.Err() != nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		_, _ = io.Copy(countWriter{&c.down}, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			c.noteErr(fmt.Errorf("download returned HTTP %d", resp.StatusCode))
			time.Sleep(250 * time.Millisecond)
		}
	}
}

func saturateUpload(ctx context.Context, c *counters) {
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 8}}
	buf := make([]byte, 1<<16)
	_, _ = rand.Read(buf)

	for {
		if ctx.Err() != nil {
			return
		}
		pr, pw := io.Pipe()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, pr)
		if err != nil {
			return
		}
		req.ContentLength = -1

		done := make(chan struct{})
		go func() {
			defer close(done)
			for ctx.Err() == nil {
				n, err := pw.Write(buf)
				if n > 0 {
					c.up.Add(int64(n))
				}
				if err != nil {
					break
				}
			}
			pw.Close()
		}()

		resp, err := client.Do(req)
		if err != nil {
			c.noteErr(err)
			pw.CloseWithError(err)
			<-done
			if ctx.Err() != nil {
				return
			}
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		<-done
	}
}
