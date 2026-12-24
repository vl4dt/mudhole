package netinfo

import (
	"context"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Hop is one observed router between this host and a destination.
type Hop struct {
	TTL  int
	Addr string
}

var ipv4RE = regexp.MustCompile(`\b(\d{1,3}\.){3}\d{1,3}\b`)

// Trace discovers the first maxHops routers on the path to target by parsing
// the output of the system traceroute tool. It never sends packets itself, so
// it needs no privileges and behaves like any other traceroute the user might
// run.
//
// Hops that do not answer are skipped rather than reported as gaps: on real
// networks most intermediate routers rate-limit or suppress traceroute probes,
// and a missing hop is not evidence of anything.
func Trace(ctx context.Context, target string, maxHops int) []Hop {
	if maxHops <= 0 {
		maxHops = 8
	}
	if target == "" {
		target = "1.1.1.1"
	}

	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "tracert", "-d", "-h", itoa(maxHops), "-w", "700", target)
		hideConsole(cmd)
	} else {
		cmd = exec.CommandContext(ctx, "traceroute", "-n", "-q", "1", "-m", itoa(maxHops), "-w", "1", target)
	}
	out, err := cmd.Output()
	text := string(out)
	if err != nil && text == "" {
		// traceroute may be absent (minimal containers, some BSDs).
		if alt, aerr := exec.CommandContext(ctx, "tracepath", "-n", "-m", itoa(maxHops), target).Output(); aerr == nil {
			text = string(alt)
		}
	}

	var hops []Hop
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ttl, err := atoi(strings.TrimSuffix(fields[0], ":"))
		if err != nil || ttl <= 0 {
			continue
		}
		m := ipv4RE.FindString(line)
		if m == "" {
			continue
		}
		hops = append(hops, Hop{TTL: ttl, Addr: m})
	}

	sort.SliceStable(hops, func(i, j int) bool { return hops[i].TTL < hops[j].TTL })

	// Deduplicate consecutive repeats, which happen when a router answers on
	// several probe lines.
	out2 := hops[:0]
	for _, h := range hops {
		if len(out2) > 0 && out2[len(out2)-1].Addr == h.Addr {
			continue
		}
		out2 = append(out2, h)
	}
	return out2
}

// LocalAddress returns this host's IPv4 address on the interface that would
// be used to reach the internet, its netmask, and the interface name. No
// packets are sent: the route lookup is local.
func LocalAddress() (ip, mask, iface string) {
	conn, err := net.Dial("udp", "1.1.1.1:53")
	if err != nil {
		return "", "", ""
	}
	defer conn.Close()
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local.IP == nil {
		return "", "", ""
	}
	ip = local.IP.String()

	ifaces, err := net.Interfaces()
	if err != nil {
		return ip, "", ""
	}
	for _, ifc := range ifaces {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || !ipnet.IP.Equal(local.IP) {
				continue
			}
			return ip, ipnet.Mask.String(), ifc.Name
		}
	}
	return ip, "", ""
}

// PublicAddress asks a public service which address this network appears as.
// It returns "" when the lookup fails, which is not an error worth reporting:
// the measurement does not depend on it.
func PublicAddress(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return ""
	}
	addr := strings.TrimSpace(string(body))
	if net.ParseIP(addr) == nil {
		return ""
	}
	return addr
}

// IPv6 reports whether this host has a routed global IPv6 address.
func IPv6() bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if ipnet.IP.To4() != nil {
			continue
		}
		if ipnet.IP.IsGlobalUnicast() && !ipnet.IP.IsPrivate() {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func atoi(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, errNotNumber
		}
		n = n*10 + int(c-'0')
	}
	return n, nil
}

type constErr string

func (e constErr) Error() string { return string(e) }

const errNotNumber = constErr("not a number")
