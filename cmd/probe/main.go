// Command probe measures latency from this machine to a ladder of network
// vantage points, finds latency episodes, and assigns blame to the segment
// that most likely caused them.
//
// Typical use:
//
//	probe -duration 10m -t gw=10.74.74.1 -t cpe=192.168.40.1 \
//	      -t hop1=10.10.20.86 -t cloudflare=1.1.1.1 -t google=8.8.8.8
//
// Targets named gw*/lan* are treated as the local gateway, cpe*/wan* as the
// ISP router, hop*/access* as ISP access hops, everything else as an anchor.
// All targets must be listed in ladder order, closest first.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/vl4dt/mudhole/analyze"
	"github.com/vl4dt/mudhole/echo"
	"github.com/vl4dt/mudhole/netinfo"
	"github.com/vl4dt/mudhole/stats"
	"github.com/vl4dt/mudhole/tcpprobe"
	"github.com/vl4dt/mudhole/verdict"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type ladder struct {
	handle *echo.Handle
	target analyze.Target
	ip     net.IP
}

func main() {
	var targetFlags, tcpFlags stringList
	duration := flag.Duration("duration", 5*time.Minute, "how long to measure")
	interval := flag.Duration("interval", 200*time.Millisecond, "delay between probes to each target")
	spikeFloor := flag.Duration("spike", 25*time.Millisecond, "latency above baseline that counts as a spike")
	outPath := flag.String("out", "", "write raw samples as JSONL to this file")
	replay := flag.String("replay", "", "analyse a previously written JSONL file instead of measuring")
	noTCP := flag.Bool("no-tcp", false, "skip the TCP cross-check")

	flag.Var(&targetFlags, "t", "ladder target as name=host (repeatable, closest first)")
	flag.Var(&tcpFlags, "tcp", "TCP cross-check target as host:port (repeatable)")
	flag.Parse()

	if *replay != "" {
		samples, order, err := loadJSONL(*replay)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read %s: %v\n", *replay, err)
			os.Exit(1)
		}
		report := analyze.Build(samples, order, analyze.Options{SpikeFloor: *spikeFloor, MinEpisode: 1})
		printReport(report, nil)
		return
	}

	if !echo.Supported() {
		fmt.Fprintln(os.Stderr, "native ICMP probing is unavailable on this platform in this build")
		os.Exit(2)
	}

	if len(targetFlags) == 0 {
		gw := netinfo.DefaultGateway()
		if gw == "" {
			fmt.Fprintln(os.Stderr, "could not determine the default gateway; pass -t gw=<ip>")
			os.Exit(2)
		}
		targetFlags = append(targetFlags, "gw="+gw)
		targetFlags = append(targetFlags, "cloudflare=1.1.1.1")
		targetFlags = append(targetFlags, "google=8.8.8.8")
	}

	var order []analyze.Target
	var ladders []*ladder
	for _, spec := range targetFlags {
		name, host, ok := strings.Cut(spec, "=")
		if !ok {
			fmt.Fprintf(os.Stderr, "bad -t value %q, want name=host\n", spec)
			os.Exit(2)
		}
		ip, err := resolve(host)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot resolve %q: %v\n", host, err)
			os.Exit(2)
		}
		t := analyze.Target{Name: name, Kind: analyze.Classify(name)}
		order = append(order, t)
		ladders = append(ladders, &ladder{target: t, ip: ip})
	}

	if len(tcpFlags) == 0 && !*noTCP {
		tcpFlags = append(tcpFlags, "1.1.1.1:443", "8.8.8.8:443")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *duration)
	defer cancel()

	fmt.Printf("Measuring for %s at %s intervals across %d vantage points...\n",
		duration.String(), interval.String(), len(ladders))

	var (
		mu      sync.Mutex
		samples []analyze.Sample
		tcpSamp = map[string][]float64{}
	)

	var wg sync.WaitGroup
	for i, l := range ladders {
		h, err := echo.Open()
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot open ICMP handle: %v\n", err)
			os.Exit(1)
		}
		l.handle = h
		wg.Add(1)
		go func(idx int, l *ladder) {
			defer wg.Done()
			defer l.handle.Close()
			// Stagger start so probes to different targets do not march in lockstep.
			offset := time.Duration(idx) * (*interval) / time.Duration(len(ladders))
			probeLoop(ctx, l, *interval, offset, func(s analyze.Sample) {
				mu.Lock()
				samples = append(samples, s)
				mu.Unlock()
			})
		}(i, l)
	}

	for _, addr := range tcpFlags {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			p := tcpprobe.New(addr, 700*time.Millisecond)
			next := time.Now().Add(2 * *interval)
			for {
				if !sleepUntil(ctx, next) {
					return
				}
				next = next.Add(*interval)
				d, err := p.Measure()
				mu.Lock()
				if err != nil {
					tcpSamp[addr] = append(tcpSamp[addr], -1)
				} else {
					tcpSamp[addr] = append(tcpSamp[addr], float64(d.Microseconds())/1000.0)
				}
				mu.Unlock()
			}
		}(addr)
	}

	wg.Wait()

	mu.Lock()
	collected := append([]analyze.Sample(nil), samples...)
	tcpCopy := map[string][]float64{}
	for k, v := range tcpSamp {
		tcpCopy[k] = append([]float64(nil), v...)
	}
	mu.Unlock()

	if *outPath != "" {
		if err := writeJSONL(*outPath, collected, order); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not write samples: %v\n", err)
		}
	}

	report := analyze.Build(collected, order, analyze.Options{
		SpikeFloor: *spikeFloor,
		MinEpisode: 1,
	})

	printReport(report, tcpCopy)
}

func probeLoop(ctx context.Context, l *ladder, interval, offset time.Duration, emit func(analyze.Sample)) {
	timeout := interval
	if timeout > 900*time.Millisecond {
		timeout = 900 * time.Millisecond
	}
	if timeout < 50*time.Millisecond {
		timeout = 50 * time.Millisecond
	}

	next := time.Now().Add(offset)
	for {
		if !sleepUntil(ctx, next) {
			return
		}
		next = next.Add(interval)

		rtt, kern, err := l.handle.SendEcho(l.ip, timeout)
		s := analyze.Sample{
			T:        time.Now().UnixNano(),
			Target:   l.target.Name,
			KernelMS: kern,
		}
		if err != nil {
			s.RTT = -1
			s.Err = err.Error()
		} else {
			s.RTT = rtt.Microseconds()
		}
		emit(s)
	}
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d <= 0 {
		select {
		case <-ctx.Done():
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// loadJSONL reads back a run and reconstructs the ladder order from the order
// targets first appear, which preserves the closest-first ordering.
func loadJSONL(path string) ([]analyze.Sample, []analyze.Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	var samples []analyze.Sample
	var order []analyze.Target
	seen := map[string]bool{}

	dec := json.NewDecoder(f)
	for {
		var s analyze.Sample
		if err := dec.Decode(&s); err != nil {
			if err == io.EOF {
				break
			}
			return nil, nil, err
		}
		samples = append(samples, s)
		if !seen[s.Target] {
			seen[s.Target] = true
			order = append(order, analyze.Target{Name: s.Target, Kind: analyze.Classify(s.Target)})
		}
	}

	// Files written before ordering was fixed may not be grouped by ladder
	// position, so restore the closest-first order from each target's role.
	sort.SliceStable(order, func(i, j int) bool {
		return kindRank(order[i].Kind) < kindRank(order[j].Kind)
	})
	return samples, order, nil
}

func kindRank(k analyze.Kind) int {
	switch k {
	case analyze.KindLocal:
		return 0
	case analyze.KindCPE:
		return 1
	case analyze.KindAccess:
		return 2
	default:
		return 3
	}
}

func writeJSONL(path string, samples []analyze.Sample, order []analyze.Target) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// Emit grouped by ladder position so a later replay reconstructs the same
	// ordering, then chronologically within each target.
	rank := map[string]int{}
	for i, t := range order {
		rank[t.Name] = i
	}
	sorted := append([]analyze.Sample(nil), samples...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, rj := rank[sorted[i].Target], rank[sorted[j].Target]
		if ri != rj {
			return ri < rj
		}
		return sorted[i].T < sorted[j].T
	})

	enc := json.NewEncoder(f)
	for _, s := range sorted {
		if err := enc.Encode(s); err != nil {
			return err
		}
	}
	return nil
}

func resolve(host string) (net.IP, error) {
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

func printReport(r *analyze.Report, tcp map[string][]float64) {
	fmt.Println()
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "TARGET\tKIND\tP50\tP95\tP99\tMAX\tJITTER\tLOSS\tSPIKES\n")
	for _, t := range r.Targets {
		loss := 0.0
		if t.Sent > 0 {
			loss = 100 * float64(t.Sent-t.Recv) / float64(t.Sent)
		}
		fmt.Fprintf(tw, "%s\t%s\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f%%\t%.1f%%\n",
			t.Name, t.Kind, t.P50, t.P95, t.P99, t.Max, t.Jitter, loss, t.SpikeRate*100)
	}
	tw.Flush()
	fmt.Println("(latency columns in milliseconds)")

	for _, n := range r.Notes {
		fmt.Printf("note: %s\n", n)
	}

	// Host-side delay: wall-clock round trip minus the kernel's own figure.
	// Only meaningful on targets far enough away to be measured in whole ms.
	var worstHost float64
	for _, t := range r.Targets {
		if t.Kind == analyze.KindAnchor && t.HostN > 20 && t.HostDelay > worstHost {
			worstHost = t.HostDelay
		}
	}
	if worstHost > 3 {
		fmt.Printf("note: about %.1fms of each round trip is being spent inside this machine\n", worstHost)
		fmt.Println("     (scheduling or driver delay, not the network). Consider the NIC driver,")
		fmt.Println("     Energy Efficient Ethernet, and interrupt moderation before blaming the ISP.")
	}

	if len(r.Episodes) == 0 {
		fmt.Printf("\nNo latency episodes detected over %s.\n", (r.Ended.Sub(r.Started)).Round(time.Second))
		printNoProblemAdvice(r)
		if len(tcp) > 0 {
			printTCP(r, tcp)
		}
		return
	}

	fmt.Printf("\nDIAGNOSIS  %d episode(s), %d degraded second(s) of %d\n",
		len(r.Episodes), r.BadSeconds, r.TotalSeconds)
	fmt.Println()
	tw = tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "#\tSTART\tDUR\tWORST\tVERDICT\tCULPRIT\tEVIDENCE\n")
	sort.SliceStable(r.Episodes, func(i, j int) bool { return r.Episodes[i].Start.Before(r.Episodes[j].Start) })
	for i, ep := range r.Episodes {
		fmt.Fprintf(tw, "%d\t%s\t%ds\t%.0fms\t%s\t%s\t%s\n",
			i+1, ep.Start.Format("15:04:05"), ep.Seconds, ep.WorstMS, ep.Verdict, ep.Culprit, ep.Evidence)
	}
	tw.Flush()

	fmt.Println()
	fmt.Println("Where the problem is:")
	for v, n := range r.Counts {
		fmt.Printf("  %-28s %d episode(s)\n", v, n)
	}

	if r.Periodicity != "" {
		fmt.Printf("\nPattern: %s\n", r.Periodicity)
	}

	printAdvice(r)
	if len(tcp) > 0 {
		printTCP(r, tcp)
	}
}

func printTCP(r *analyze.Report, tcp map[string][]float64) {
	fmt.Println("\nTCP cross-check (independent of ICMP):")
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "TARGET\tP50\tP95\tP99\tLOSS\n")
	names := make([]string, 0, len(tcp))
	for k := range tcp {
		names = append(names, k)
	}
	sort.Strings(names)

	var tcpP95, tcpLoss float64
	var haveTCP bool
	for _, name := range names {
		vals := tcp[name]
		if len(vals) == 0 {
			continue
		}
		var ok []float64
		loss := 0
		for _, v := range vals {
			if v < 0 {
				loss++
				continue
			}
			ok = append(ok, v)
		}
		if len(ok) < 3 {
			continue
		}
		sorted := stats.Sorted(ok)
		lossPct := 100 * float64(loss) / float64(len(vals))
		p95 := stats.Percentile(sorted, 0.95)
		fmt.Fprintf(tw, "%s\t%.1f\t%.1f\t%.1f\t%.1f%%\n",
			name,
			stats.Percentile(sorted, 0.50), p95,
			stats.Percentile(sorted, 0.99), lossPct)
		if p95 > tcpP95 {
			tcpP95 = p95
		}
		if lossPct > tcpLoss {
			tcpLoss = lossPct
		}
		haveTCP = true
	}
	tw.Flush()

	if !haveTCP {
		return
	}

	// Compare against ICMP on the public anchors. TCP is the honest witness:
	// routers cannot deprioritise a TCP handshake.
	var icmpP95, icmpLoss float64
	for _, t := range r.Targets {
		if t.Kind != analyze.KindAnchor || t.Sent == 0 {
			continue
		}
		if t.P95 > icmpP95 {
			icmpP95 = t.P95
		}
		l := 100 * float64(t.Sent-t.Recv) / float64(t.Sent)
		if l > icmpLoss {
			icmpLoss = l
		}
	}

	fmt.Println()
	fmt.Println("Verdict: " + verdict.TCPCrossCheck(icmpP95, icmpLoss, tcpP95, tcpLoss))
}

func printNoProblemAdvice(r *analyze.Report) {
	for _, t := range r.Targets {
		if t.Kind == analyze.KindLocal && t.P50 > 5 {
			fmt.Printf("\nNote: your own gateway answers in %.1fms, which is high for a LAN.\n", t.P50)
			fmt.Println("Check the cable, the switch port, and this machine's NIC power settings.")
		}
		if t.Kind == analyze.KindCPE && t.P50 > 5 {
			fmt.Printf("\nNote: the ISP router answers in %.1fms. If it is a separate device in front\n", t.P50)
			fmt.Println("of your own router, consider putting it into bridge/passthrough mode.")
		}
	}
}

func printAdvice(r *analyze.Report) {
	order := []analyze.Verdict{
		analyze.VerdictLocal,
		analyze.VerdictCPE,
		analyze.VerdictAccess,
		analyze.VerdictUpstreamOfRouter,
		analyze.VerdictUpstream,
		analyze.VerdictRemote,
		analyze.VerdictIcmpFilter,
		analyze.VerdictUnclear,
	}

	var printed bool
	for _, v := range order {
		if r.Counts[v] == 0 {
			continue
		}
		if !printed {
			fmt.Println("\nWhat to do:")
			printed = true
		}
		a := verdict.For(v)
		fmt.Printf("  - %s: %s\n", a.Title, a.Body)
	}
}
