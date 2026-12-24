// Command bloat measures bufferbloat and reports whether the responsible queue
// is inside your own network or upstream of your router.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/vl4dt/mudhole/loadtest"
	"github.com/vl4dt/mudhole/netinfo"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var targetFlags stringList
	idleDur := flag.Duration("idle", 6*time.Second, "idle baseline duration")
	loadDur := flag.Duration("load", 12*time.Second, "duration to hold the link saturated")
	dir := flag.String("dir", "both", "saturate: up, down or both")
	streams := flag.Int("streams", 4, "parallel transfers per direction")
	flag.Var(&targetFlags, "t", "target as name=host (repeatable)")
	flag.Parse()

	if len(targetFlags) == 0 {
		gw := netinfo.DefaultGateway()
		if gw == "" {
			fmt.Fprintln(os.Stderr, "could not determine the default gateway; pass -t gw=<ip>")
			os.Exit(2)
		}
		targetFlags = append(targetFlags, "gw="+gw, "cloudflare=1.1.1.1", "google=8.8.8.8")
	}

	var points []loadtest.Point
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
		local := strings.HasPrefix(name, "gw") || strings.HasPrefix(name, "lan")
		points = append(points, loadtest.Point{Name: name, IP: ip, Local: local})
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	fmt.Printf("Phase 1/2: idle baseline for %s\n", idleDur.String())
	fmt.Printf("Phase 2/2: saturating link (%s, %d streams) for %s\n", *dir, *streams, loadDur.String())

	res := loadtest.Run(ctx, points, loadtest.Options{
		Idle: *idleDur, Load: *loadDur, Dir: *dir, Streams: *streams,
	})

	if res.Error != "" {
		fmt.Fprintf(os.Stderr, "%s\n", res.Error)
		os.Exit(1)
	}

	fmt.Println()
	fmt.Printf("Achieved under load: %.1f Mbps down, %.1f Mbps up\n", res.DownMbps, res.UpMbps)

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "TARGET\tIDLE P50\tLOADED P50\tADDED\tIDLE P95\tLOADED P95\tP95 ADDED\tLOSS\n")
	for _, r := range res.Rows {
		fmt.Fprintf(tw, "%s\t%.1f\t%.1f\t%+.1f\t%.1f\t%.1f\t%+.1f\t%.1f%%\n",
			r.Name, r.IdleP50, r.LoadP50, r.Added, r.IdleP95, r.LoadP95, r.AddedP95, r.Loss)
	}
	tw.Flush()
	fmt.Println("(milliseconds)")

	fmt.Println()
	fmt.Printf("Grade %s: %s\n", res.Grade, res.Headline)
	for _, n := range res.Notes {
		fmt.Printf("  %s\n", n)
	}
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
