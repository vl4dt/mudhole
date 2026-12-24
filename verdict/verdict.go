// Package verdict turns analysis output into advice a person can act on.
//
// It exists so the CLI and the desktop app give the same recommendations. The
// measurement and the diagnosis live in internal/analyze; only the wording
// belongs here.
package verdict

import (
	"fmt"

	"github.com/vl4dt/mudhole/analyze"
)

// Advice is one recommendation.
type Advice struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// For returns the advice for a verdict.
func For(v analyze.Verdict) Advice {
	switch v {
	case analyze.VerdictLocal:
		return Advice{
			Title: "Local segment",
			Body: "The gateway itself was slow or dropping. Look at this PC's NIC driver, " +
				"Energy Efficient Ethernet, interrupt moderation and power saving; then cabling and " +
				"the switch port. A second machine on the LAN can tell you whether it is this host or the wire.",
		}
	case analyze.VerdictCPE:
		return Advice{
			Title: "ISP router",
			Body: "The device between your router and the ISP added the latency. It is very likely " +
				"double-NATing you. Put it in bridge/passthrough mode, or enable its own SQM if it has one.",
		}
	case analyze.VerdictAccess:
		return Advice{
			Title: "ISP access network",
			Body: "Congestion or line errors on the ISP side of the demarcation. Check modem " +
				"signal levels (SNR, power, FEC/CRC error counters) and open a ticket with these timestamps.",
		}
	case analyze.VerdictUpstreamOfRouter:
		return Advice{
			Title: "Upstream of your router",
			Body: "Latency grew across the ISP access hop and beyond, with no single segment " +
				"dominating. Your PC, LAN and router are not implicated. Report it with the timestamps.",
		}
	case analyze.VerdictUpstream:
		return Advice{
			Title: "Upstream transit",
			Body: "Latency appeared beyond your ISP's access network, across all anchors. " +
				"Nothing on your side fixes this; report it with the timestamps and the affected targets.",
		}
	case analyze.VerdictRemote:
		return Advice{
			Title: "Remote endpoint or path",
			Body: "Only some destinations degraded, so this is likely the game server or its hosting " +
				"provider rather than your line. Compare several game regions to confirm.",
		}
	case analyze.VerdictIcmpFilter:
		return Advice{
			Title: "ICMP artifact",
			Body: "One anchor's ping replies were dropped or delayed while nothing else moved. " +
				"This is rate limiting on that host, not a fault on your line. Ignore it.",
		}
	default:
		return Advice{
			Title: "Inconclusive",
			Body: "External latency rose but no measured hop accounted for it. That usually means " +
				"ICMP deprioritisation in the path. Rely on the TCP cross-check, or add a second vantage " +
				"point (another machine, or the router itself) to break the tie.",
		}
	}
}

// TCPCrossCheck compares ICMP and TCP views of the same path. Routers can
// deprioritise ICMP, but they cannot deprioritise a TCP handshake, so a
// disagreement between the two is itself the answer.
func TCPCrossCheck(icmpP95, icmpLoss, tcpP95, tcpLoss float64) string {
	switch {
	case icmpLoss > 5 && tcpLoss < 1:
		return fmt.Sprintf(
			"ICMP reported up to %.1f%% loss but TCP reported %.1f%%. That loss is an ICMP rate "+
				"limit, not real packet loss. Do not take it to your ISP.", icmpLoss, tcpLoss)
	case tcpP95 > icmpP95*0.8 && tcpP95 > 50:
		return fmt.Sprintf(
			"TCP corroborates the degradation (TCP p95 %.0fms vs ICMP p95 %.0fms). The latency is "+
				"real and affects real traffic, not just ping replies.", tcpP95, icmpP95)
	case icmpP95 > tcpP95+15:
		return fmt.Sprintf(
			"ICMP p95 (%.0fms) exceeds TCP p95 (%.0fms). Some of the apparent spiking is routers "+
				"deprioritising ping. Weight the TCP figures more heavily.", icmpP95, tcpP95)
	default:
		return fmt.Sprintf("ICMP p95 %.0fms and TCP p95 %.0fms are broadly consistent.", icmpP95, tcpP95)
	}
}
