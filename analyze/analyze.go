// Package analyze turns a stream of latency samples into a verdict about where
// the problem lives.
//
// The central idea is to work with *incremental* latency along a ladder of
// vantage points (local gateway, ISP customer-premises equipment, access
// hops, public anchors) rather than absolute round-trip time. A router that
// deprioritises ICMP replies can show a permanently high absolute RTT while
// forwarding traffic perfectly well; what matters is how much latency each
// segment adds during a bad period compared with its own normal behaviour.
//
// Blame is assigned to the earliest segment in the ladder that adds
// significant latency or drops packets. Because the ladder is ordered from
// the user outward, "earliest" means "closest to home", which is also the
// segment the user has the most control over.
package analyze

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vl4dt/mudhole/stats"
)

// Kind describes a target's position in the measurement ladder.
type Kind string

const (
	KindLocal  Kind = "local"  // this machine's default gateway
	KindCPE    Kind = "cpe"    // ISP-supplied router/modem sitting in front of ours
	KindAccess Kind = "access" // ISP access/aggregation network
	KindAnchor Kind = "anchor" // public reference targets
)

// Target is one vantage point, in ladder order (closest to the host first).
type Target struct {
	Name string
	Kind Kind
}

// Classify infers a target's role from its label. Labels are user-supplied so
// the naming convention keeps configuration terse.
func Classify(name string) Kind {
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "gw"), strings.HasPrefix(n, "lan"):
		return KindLocal
	case strings.HasPrefix(n, "cpe"), strings.HasPrefix(n, "wan"):
		return KindCPE
	case strings.HasPrefix(n, "hop"), strings.HasPrefix(n, "access"):
		return KindAccess
	default:
		return KindAnchor
	}
}

// Sample is one measurement. RTT is in microseconds; -1 means the probe was
// sent but no reply arrived.
type Sample struct {
	T        int64 // unix nanoseconds
	Target   string
	RTT      int64  // microseconds, -1 for loss
	KernelMS uint32 // Windows' own RTT opinion, whole milliseconds
	Err      string
}

// Verdict names the segment most likely responsible for an episode.
type Verdict string

const (
	VerdictLocal            Verdict = "local-network-or-host"
	VerdictCPE              Verdict = "isp-router"
	VerdictAccess           Verdict = "isp-access-network"
	VerdictUpstreamOfRouter Verdict = "upstream-of-your-router"
	VerdictUpstream         Verdict = "upstream-transit"
	VerdictRemote           Verdict = "remote-endpoint-or-path"
	VerdictUnclear          Verdict = "unclear"
	VerdictIcmpFilter       Verdict = "icmp-artifact"
)

// TargetReport summarises one vantage point over the whole run.
type TargetReport struct {
	Name      string
	Kind      Kind
	Sent      int
	Recv      int
	P50       float64 // ms
	P90       float64
	P95       float64
	P99       float64
	Max       float64
	Jitter    float64
	SpikeRate float64 // fraction of samples above baseline+threshold
	Threshold float64 // ms above baseline considered a spike

	// HostDelay is the median excess of wall-clock round trip over the
	// kernel's own reported round trip, in ms. It isolates delay that
	// happened inside this machine rather than on the wire: scheduling,
	// DPC/ISR time, or driver stalls. It has roughly 1ms of quantisation
	// because Windows reports RTT in whole milliseconds.
	HostDelay float64
	HostN     int
}

// Episode is a contiguous stretch of bad external latency.
type Episode struct {
	Start    time.Time
	End      time.Time
	Seconds  int
	WorstMS  float64
	Verdict  Verdict
	Bad      []string // targets that were bad
	Culprit  string   // segment that added the latency
	Added    float64  // how much extra latency that segment added, ms
	Lossy    bool
	Evidence string
}

// Report is the full diagnosis.
type Report struct {
	Started      time.Time
	Ended        time.Time
	Targets      []*TargetReport
	Episodes     []Episode
	BadSeconds   int
	TotalSeconds int
	Counts       map[Verdict]int
	Periodicity  string
	Notes        []string
}

// Options tunes spike detection.
type Options struct {
	SpikeFloor time.Duration // absolute floor for "this is a spike"
	MinEpisode int           // ignore episodes shorter than this many seconds
}

// DefaultOptions are sensible for interactive/gaming latency.
func DefaultOptions() Options {
	return Options{
		SpikeFloor: 25 * time.Millisecond,
		MinEpisode: 1,
	}
}

type secAgg struct {
	vals []float64 // ms
	loss int
}

// Build analyses the samples and produces a report. order must list targets
// in ladder order.
func Build(samples []Sample, order []Target, opts Options) *Report {
	if opts.SpikeFloor <= 0 {
		opts.SpikeFloor = 25 * time.Millisecond
	}
	if opts.MinEpisode <= 0 {
		opts.MinEpisode = 1
	}

	r := &Report{Counts: map[Verdict]int{}}
	if len(samples) == 0 {
		r.Notes = append(r.Notes, "no samples were collected")
		return r
	}

	// Per-target raw values and per-second aggregation.
	byTarget := map[string][]float64{}
	perSec := map[int64]map[string]*secAgg{}
	minT, maxT := samples[0].T, samples[0].T

	for _, s := range samples {
		if s.T < minT {
			minT = s.T
		}
		if s.T > maxT {
			maxT = s.T
		}
		sec := s.T / int64(time.Second)
		if perSec[sec] == nil {
			perSec[sec] = map[string]*secAgg{}
		}
		agg := perSec[sec][s.Target]
		if agg == nil {
			agg = &secAgg{}
			perSec[sec][s.Target] = agg
		}
		if s.RTT < 0 {
			agg.loss++
			continue
		}
		ms := float64(s.RTT) / 1000.0
		agg.vals = append(agg.vals, ms)
		byTarget[s.Target] = append(byTarget[s.Target], ms)
	}

	r.Started = time.Unix(0, minT)
	r.Ended = time.Unix(0, maxT)
	r.TotalSeconds = int((maxT - minT) / int64(time.Second))
	if r.TotalSeconds < 1 {
		r.TotalSeconds = 1
	}

	// Probe counts and usability. Intermediate routers frequently filter or
	// rate-limit ICMP, so a target that answers too few probes must not be
	// allowed to influence the ladder analysis.
	sentCount := map[string]int{}
	recvCount := map[string]int{}
	hostDelay := map[string][]float64{}
	for _, s := range samples {
		sentCount[s.Target]++
		if s.RTT >= 0 {
			recvCount[s.Target]++
			if s.KernelMS > 0 {
				hostDelay[s.Target] = append(hostDelay[s.Target],
					float64(s.RTT)/1000.0-float64(s.KernelMS))
			}
		}
	}
	usable := map[string]bool{}
	for _, t := range order {
		if sentCount[t.Name] == 0 {
			continue
		}
		ratio := float64(recvCount[t.Name]) / float64(sentCount[t.Name])
		usable[t.Name] = recvCount[t.Name] >= 10 && ratio >= 0.2
	}

	// Baseline per target.
	baseline := map[string]float64{}
	thresh := map[string]float64{}
	for _, t := range order {
		if !usable[t.Name] {
			continue
		}
		vals := byTarget[t.Name]
		if len(vals) == 0 {
			continue
		}
		sorted := stats.Sorted(vals)
		p50 := stats.Percentile(sorted, 0.50)
		mad := stats.MAD(vals)
		baseline[t.Name] = p50
		th := 6 * mad
		if th < opts.SpikeFloor.Seconds()*1000 {
			th = opts.SpikeFloor.Seconds() * 1000
		}
		thresh[t.Name] = th
	}

	// Per-target report.
	for _, t := range order {
		vals := byTarget[t.Name]
		tr := &TargetReport{Name: t.Name, Kind: t.Kind, Sent: sentCount[t.Name], Recv: recvCount[t.Name]}
		if !usable[t.Name] && tr.Sent > 0 {
			loss := 100 * float64(tr.Sent-tr.Recv) / float64(tr.Sent)
			r.Notes = append(r.Notes, fmt.Sprintf(
				"%s answered only %.0f%% of probes and is excluded from the analysis; it likely filters ICMP",
				t.Name, 100-loss))
		}
		if len(vals) > 0 {
			sorted := stats.Sorted(vals)
			tr.P50 = stats.Percentile(sorted, 0.50)
			tr.P90 = stats.Percentile(sorted, 0.90)
			tr.P95 = stats.Percentile(sorted, 0.95)
			tr.P99 = stats.Percentile(sorted, 0.99)
			tr.Max = sorted[len(sorted)-1]
			tr.Jitter = stats.Jitter(vals)
			tr.Threshold = thresh[t.Name]
			var sp int
			for _, v := range vals {
				if v > baseline[t.Name]+thresh[t.Name] {
					sp++
				}
			}
			tr.SpikeRate = float64(sp) / float64(len(vals))
		}
		if hd := hostDelay[t.Name]; len(hd) > 2 {
			tr.HostDelay = stats.Median(hd)
			tr.HostN = len(hd)
		}
		r.Targets = append(r.Targets, tr)
	}

	// Median latency per target per second.
	secMed := map[int64]map[string]float64{}
	secLoss := map[int64]map[string]float64{}
	for sec, m := range perSec {
		secMed[sec] = map[string]float64{}
		secLoss[sec] = map[string]float64{}
		for name, agg := range m {
			if !usable[name] {
				continue
			}
			if len(agg.vals) > 0 {
				secMed[sec][name] = stats.Median(agg.vals)
			}
			total := len(agg.vals) + agg.loss
			if total > 0 {
				secLoss[sec][name] = float64(agg.loss) / float64(total)
			}
		}
	}

	// A target is bad in a second if it is slow relative to itself, or lossy.
	badIn := func(sec int64, name string) (bool, bool) {
		med, okMed := secMed[sec][name]
		loss := secLoss[sec][name]
		base, hasBase := baseline[name]
		if !hasBase {
			return false, false
		}
		if loss >= 0.34 {
			return true, true
		}
		if !okMed {
			return false, false
		}
		return med > base+thresh[name], false
	}

	// Seed episodes from anchor badness: anchors are what the user feels.
	badSecs := map[int64]bool{}
	for sec := range perSec {
		for _, t := range order {
			if t.Kind != KindAnchor {
				continue
			}
			if bad, _ := badIn(sec, t.Name); bad {
				badSecs[sec] = true
			}
		}
	}

	secs := make([]int64, 0, len(badSecs))
	for s := range badSecs {
		secs = append(secs, s)
	}
	sort.Slice(secs, func(i, j int) bool { return secs[i] < secs[j] })
	r.BadSeconds = len(secs)

	// Baseline incremental latency between consecutive ladder rungs.
	baseDelta := map[string]float64{}
	for i, t := range order {
		if i == 0 {
			baseDelta[t.Name] = baseline[t.Name]
			continue
		}
		prev := order[i-1].Name
		var deltas []float64
		for sec := range secMed {
			a, okA := secMed[sec][t.Name]
			b, okB := secMed[sec][prev]
			if okA && okB {
				deltas = append(deltas, a-b)
			}
		}
		if len(deltas) > 0 {
			baseDelta[t.Name] = stats.Median(deltas)
		}
	}

	// Group bad seconds into episodes, tolerating a single clean second.
	var episodes []Episode
	var cur *Episode
	var prevSec int64
	flush := func() {
		if cur == nil {
			return
		}
		if cur.Seconds >= opts.MinEpisode {
			episodes = append(episodes, *cur)
		}
		cur = nil
	}
	for _, sec := range secs {
		if cur != nil && sec-prevSec > 2 {
			flush()
		}
		if cur == nil {
			cur = &Episode{Start: time.Unix(0, sec*int64(time.Second))}
		}
		cur.Seconds++
		cur.End = time.Unix(0, (sec+1)*int64(time.Second))
		prevSec = sec
	}
	flush()

	// Diagnose each episode.
	floor := opts.SpikeFloor.Seconds() * 1000 * 0.8
	for i := range episodes {
		diagnose(&episodes[i], order, secMed, secLoss, baseDelta, badIn, floor)
	}

	// Drop episodes that produced no external evidence at all.
	kept := episodes[:0]
	for _, ep := range episodes {
		if ep.WorstMS > 0 || len(ep.Bad) > 0 {
			kept = append(kept, ep)
			r.Counts[ep.Verdict]++
		}
	}
	r.Episodes = kept

	r.Periodicity = periodicityHint(kept)
	if r.BadSeconds > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf(
			"%.1f%% of the run was spent in degraded external latency",
			100*float64(r.BadSeconds)/float64(r.TotalSeconds)))
	}
	return r
}

// diagnose assigns blame for one episode using incremental latency.
func diagnose(
	ep *Episode,
	order []Target,
	secMed map[int64]map[string]float64,
	secLoss map[int64]map[string]float64,
	baseDelta map[string]float64,
	badIn func(int64, string) (bool, bool),
	floorMS float64,
) {
	lo, hi := ep.Start.Unix(), ep.End.Unix()

	// Which targets were consistently bad during this episode, and how bad?
	type ev struct {
		name      string
		kind      Kind
		badFrac   float64
		meanDelta float64
		added     float64
		lossFrac  float64
		worst     float64
	}
	var evs []ev
	for _, t := range order {
		var nSec, nBad, nLoss int
		var deltaSum float64
		var nDelta int
		var worst float64
		for s := lo; s <= hi; s++ {
			lf, probed := secLoss[s][t.Name]
			if !probed {
				continue
			}
			nSec++
			if lf >= 0.34 {
				nLoss++
			}
			if med, ok := secMed[s][t.Name]; ok && med > worst {
				worst = med
			}
			if bad, _ := badIn(s, t.Name); bad {
				nBad++
			}
		}
		if nSec == 0 {
			continue
		}
		// Incremental latency for this rung during the episode.
		idx := indexOf(order, t.Name)
		if idx >= 0 {
			for s := lo; s <= hi; s++ {
				cur, okCur := secMed[s][t.Name]
				if !okCur {
					continue
				}
				if idx == 0 {
					deltaSum += cur
					nDelta++
					continue
				}
				prev, okPrev := secMed[s][order[idx-1].Name]
				if !okPrev {
					continue
				}
				deltaSum += cur - prev
				nDelta++
			}
		}
		e := ev{name: t.Name, kind: t.Kind, worst: worst}
		e.badFrac = float64(nBad) / float64(nSec)
		e.lossFrac = float64(nLoss) / float64(nSec)
		if nDelta > 0 {
			e.meanDelta = deltaSum / float64(nDelta)
			e.added = e.meanDelta - baseDelta[t.Name]
		}
		evs = append(evs, e)
	}

	// Record the worst external latency and which anchors were bad.
	for _, e := range evs {
		if e.kind == KindAnchor && e.badFrac >= 0.5 {
			ep.Bad = append(ep.Bad, e.name)
			if e.worst > ep.WorstMS {
				ep.WorstMS = e.worst
			}
		}
	}

	// Culpability: a rung is to blame if it added latency beyond its own
	// baseline, or if it was losing packets.
	var culprit *ev
	for i := range evs {
		e := &evs[i]
		slow := e.added > floorMS && e.badFrac >= 0.5
		lossy := e.lossFrac >= 0.34
		if !slow && !lossy {
			continue
		}
		if culprit == nil {
			culprit = e
		}
		if lossy {
			ep.Lossy = true
		}
	}

	// If no single rung crossed the threshold, latency was added in smaller
	// amounts across several segments. Attribute to the largest contributor
	// rather than giving up, as long as some rung clearly moved.
	distributed := false
	if culprit == nil && len(ep.Bad) > 0 {
		var best *ev
		for i := range evs {
			if best == nil || evs[i].added > best.added {
				best = &evs[i]
			}
		}
		if best != nil && best.added > floorMS/2 {
			culprit = best
			distributed = true
		}
	}

	if culprit == nil {
		// Nothing in the measured ladder accounts for it. Most often this is
		// ICMP deprioritisation somewhere in the path, or the remote server.
		ep.Verdict = VerdictUnclear
		ep.Culprit = "no hop in the ladder added measurable latency"
		ep.Evidence = "external latency rose but every measured rung stayed within its own baseline"
		return
	}

	ep.Culprit = culprit.name
	ep.Added = culprit.added

	// Loss with no accompanying latency rise at a single anchor is almost
	// always ICMP rate limiting rather than a real endpoint problem.
	lossOnly := culprit.lossFrac >= 0.34 && culprit.added <= floorMS/2
	anchors := anchorNames(order)

	switch {
	case lossOnly && culprit.kind == KindAnchor && len(ep.Bad) < len(anchors):
		ep.Verdict = VerdictIcmpFilter
	case culprit.kind == KindLocal:
		ep.Verdict = VerdictLocal
	case culprit.kind == KindCPE:
		ep.Verdict = VerdictCPE
	case culprit.kind == KindAccess && distributed:
		// Latency grew across the access hop and beyond without one segment
		// dominating. Still outside the user's router either way.
		ep.Verdict = VerdictUpstreamOfRouter
	case culprit.kind == KindAccess:
		ep.Verdict = VerdictAccess
	case culprit.kind == KindAnchor && distributed:
		ep.Verdict = VerdictUpstreamOfRouter
	case culprit.kind == KindAnchor && len(ep.Bad) == len(anchors) && len(anchors) > 1:
		ep.Verdict = VerdictUpstream
	default:
		ep.Verdict = VerdictRemote
	}

	var parts []string
	if culprit.lossFrac >= 0.34 {
		parts = append(parts, fmt.Sprintf("%.0f%% packet loss at %s", culprit.lossFrac*100, culprit.name))
	}
	if culprit.added > floorMS/2 {
		parts = append(parts, fmt.Sprintf("+%.0fms added at %s", culprit.added, culprit.name))
	}
	if distributed {
		parts = append(parts, "largest single share; latency was spread across segments")
	}
	ep.Evidence = strings.Join(parts, ", ")
}

func indexOf(order []Target, name string) int {
	for i, t := range order {
		if t.Name == name {
			return i
		}
	}
	return -1
}

func anchorNames(order []Target) []string {
	var out []string
	for _, t := range order {
		if t.Kind == KindAnchor {
			out = append(out, t.Name)
		}
	}
	return out
}

// periodicityHint looks for regular spacing between episodes, which usually
// means a scheduled device activity rather than random congestion.
func periodicityHint(eps []Episode) string {
	if len(eps) < 3 {
		return ""
	}
	var gaps []float64
	for i := 1; i < len(eps); i++ {
		gaps = append(gaps, eps[i].Start.Sub(eps[i-1].Start).Seconds())
	}
	m := stats.Median(gaps)
	if m <= 0 {
		return ""
	}
	mad := stats.MAD(gaps)
	if mad/m < 0.15 {
		return fmt.Sprintf("episodes recur roughly every %.0fs, which suggests a scheduled or periodic cause rather than random congestion", m)
	}
	return ""
}
