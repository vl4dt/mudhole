// Package advice turns measurements into instructions.
//
// A verdict says whose fault it is. That is the hard part, but it is not what
// people act on: they act on "change this setting to this value". This package
// closes that gap, and it only ever recommends something the measurements
// actually support. When the evidence is thin it says so in Confidence rather
// than inventing a cause.
//
// The rules are ordered by expected return on effort, not by severity: a
// toggle that removes most of the spike comes before a cable swap, and a cable
// swap comes before opening a ticket with the ISP.
package advice

import (
	"fmt"
	"math"
	"sort"

	"github.com/vl4dt/mudhole/analyze"
	"github.com/vl4dt/mudhole/loadtest"
)

// Facts is everything the engine is allowed to reason from.
type Facts struct {
	ElapsedSeconds int

	GatewayIP     string
	GatewayVendor string // machine key from netinfo.Vendor, "" when unknown
	GatewayName   string // display name, "" when unknown
	CPEIP         string
	DoubleNAT     bool
	Wireless      bool

	GatewayP95  float64
	GatewayLoss float64
	HostDelay   float64

	UpMbps float64

	Verdicts    map[analyze.Verdict]int
	BadSeconds  int
	Periodicity string

	Bloat *loadtest.Result

	ICMPLoss float64
	TCPLoss  float64

	GameActive string // display name of the game running, "" when none detected
}

// Recommendation is one thing to do.
type Recommendation struct {
	ID         string   `json:"id"`
	Priority   int      `json:"priority"`
	Title      string   `json:"title"`
	Why        string   `json:"why"`
	Steps      []string `json:"steps"`
	Impact     string   `json:"impact"`
	Confidence string   `json:"confidence"` // "high", "likely", "worth checking"
	Evidence   []string `json:"evidence"`
}

// Confidence labels.
const (
	High          = "high"
	Likely        = "likely"
	WorthChecking = "worth checking"
)

// Recommend returns the recommendations justified by f, most useful first.
func Recommend(f Facts) []Recommendation {
	recs := []*Recommendation{
		ruleLocal(f),
		ruleHostDelay(f),
		ruleSQM(f),
		ruleDoubleNAT(f),
		ruleWireless(f),
		ruleBloatNeeded(f),
		ruleLineQuality(f),
		rulePeriodic(f),
		ruleIcmpArtifact(f),
		ruleGameContext(f),
		ruleAllClear(f),
		ruleNothingYet(f),
	}

	out := make([]Recommendation, 0, len(recs))
	for _, r := range recs {
		if r != nil {
			out = append(out, *r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority < out[j].Priority })
	return out
}

// ruleLocal fires when the user's own gateway is the problem. Everything else
// downstream is meaningless until this is clean, so it comes first.
func ruleLocal(f Facts) *Recommendation {
	if f.GatewayP95 <= 3 && f.GatewayLoss < 0.5 {
		return nil
	}
	steps := []string{
		"Move this machine to a different switch port, or a different cable.",
		"Run the app on a second device on the same LAN. If it is clean there, the problem is this PC's NIC or cable, not the network.",
		"Check the adapter's power saving: Energy Efficient Ethernet, Green Ethernet, and 'allow the computer to turn off this device'.",
	}
	if f.Wireless {
		steps = append([]string{"Switch this machine to a wired connection for the test. Wi-Fi airtime is a queue of its own."}, steps...)
	}
	gw := "your own gateway"
	if f.GatewayIP != "" {
		gw = f.GatewayIP
	}
	return &Recommendation{
		ID:       "local-segment",
		Priority: 5,
		Title:    "Fix the local segment before anything else",
		Why: fmt.Sprintf(
			"Latency to %s reached %.1fms at p95 with %.1f%% loss. "+
				"A LAN hop should be under a millisecond and lose nothing, so this is your "+
				"cable, switch port or network adapter — not the internet.",
			gw, f.GatewayP95, f.GatewayLoss),
		Steps:      steps,
		Impact:     "Removes a source of delay that affects every packet, including every game packet.",
		Confidence: High,
		Evidence:   []string{fmtMs("gateway p95", f.GatewayP95), fmtPct("gateway loss", f.GatewayLoss)},
	}
}

// ruleHostDelay fires when the PC itself is holding packets.
func ruleHostDelay(f Facts) *Recommendation {
	if f.HostDelay <= 3 {
		return nil
	}
	return &Recommendation{
		ID:       "host-delay",
		Priority: 10,
		Title:    "About " + ms(f.HostDelay) + " of every round trip is spent inside this PC",
		Why: fmt.Sprintf(
			"Windows timed its own echo replies %.1fms faster than the wall clock did. "+
				"The difference happened in this machine's network stack — scheduling, "+
				"interrupt moderation or a driver stall — and no amount of ISP escalation will fix it.",
			f.HostDelay),
		Steps: []string{
			"Update the network adapter driver from the vendor, not Windows Update.",
			"Turn off Energy Efficient Ethernet and Green Ethernet in the adapter's advanced settings.",
			"Set 'Interrupt Moderation' to disabled, and 'Power Saving Mode' to off.",
			"Set the Windows power plan to High performance, and disable PCIe link state power management.",
			"Uninstall third-party 'gaming network optimizer' tools; they add a filter driver to every packet.",
		},
		Impact:     "Removes up to " + ms(f.HostDelay) + " from every single packet, in and out.",
		Confidence: Likely,
		Evidence:   []string{"wall clock − kernel RTT = " + ms(f.HostDelay)},
	}
}

// ruleSQM is the headline fix for a bufferbloat that sits upstream of the
// router: it is one setting, it is reversible, and it addresses the queue the
// measurements actually found.
func ruleSQM(f Facts) *Recommendation {
	if f.Bloat == nil || f.Bloat.Error != "" {
		return nil
	}
	added := anchorAddedP95(f.Bloat)
	if !f.Bloat.Upstream && added <= 60 {
		return nil
	}

	up := f.Bloat.UpMbps
	if up <= 0 {
		up = f.UpMbps
	}
	target := int(math.Floor(up * 0.85))
	if target < 1 {
		target = 1
	}

	steps := []string{}
	switch f.GatewayVendor {
	case "ubiquiti":
		steps = append(steps,
			"In your UniFi gateway: Settings → Internet → your WAN connection → Advanced → switch on Smart Queues.")
	case "mikrotik":
		steps = append(steps,
			"In RouterOS, add a queue tree on the WAN interface using cake or fq-codel, with max-limit set to the upload figure below.")
	case "fritzbox":
		steps = append(steps,
			"On the FRITZ!Box, open Internet → Filters → Priorisierung and give your gaming device real-time priority. AVM has no raw rate limiter, so this is the closest equivalent.")
	default:
		router := "router"
		if f.GatewayName != "" {
			router = f.GatewayName + " router"
		}
		steps = append(steps,
			"Look in your "+router+"'s WAN/Internet settings for SQM, QoS, 'smart queue', 'bufferbloat control' or 'gaming prioritisation'. On OpenWrt it is the SQM package with cake.")
	}
	steps = append(steps,
		fmt.Sprintf("Set the upload rate to %d Mbps — roughly 85%% of the %.1f Mbps this test actually achieved.", target, up),
		"Leave download shaping off for now. The queue formed on upload, and shaping a direction that is not queueing costs throughput for nothing.")
	if f.DoubleNAT {
		steps = append(steps,
			"This still works with the second router in front of you: it moves the bottleneck into your own device, ahead of the ISP's unmanaged queue. That is exactly the point.")
	}
	steps = append(steps,
		"Run the bufferbloat test again. The grade should move to A or B; if it does not, lower the figure by another 10%.")

	confidence := High
	if !f.Bloat.Upstream {
		confidence = Likely
	}

	return &Recommendation{
		ID:       "sqm",
		Priority: 15,
		Title:    fmt.Sprintf("Cap upload at %d Mbps with SQM", target),
		Why: fmt.Sprintf(
			"With the link saturated, latency rose %+.0fms at p95 towards the internet, while your own "+
				"gateway stayed at %.1fms under the same load. The queue is not in your LAN and not in "+
				"your router: it forms where the %.1f Mbps uplink meets a buffer nobody is managing. "+
				"Shaping just below that rate keeps the queue on your side, where it stays shallow.",
			added, gatewayLoadP95(f.Bloat), up),
		Steps:      steps,
		Impact:     fmt.Sprintf("Should cut the %+.0fms p95 spike to roughly 20ms, for about 15%% of your upload rate.", added),
		Confidence: confidence,
		Evidence: []string{
			fmtMs("p95 under load", added),
			fmtMs("gateway p95 under load", gatewayLoadP95(f.Bloat)),
			fmt.Sprintf("upload %.1f Mbps", up),
		},
	}
}

// ruleDoubleNAT names the extra router in the path, when there is one.
func ruleDoubleNAT(f Facts) *Recommendation {
	if !f.DoubleNAT || f.CPEIP == "" {
		return nil
	}
	return &Recommendation{
		ID:       "double-nat",
		Priority: 25,
		Title:    "Put the ISP modem in bridge mode (" + f.CPEIP + ")",
		Why: fmt.Sprintf(
			"The device at %s is not just a modem: it is still routing and NATing, because your "+
				"traffic crosses its private address before it reaches the internet. That is the ISP's "+
				"cable modem sitting in router mode behind your own router. Bridge mode turns it into "+
				"a modem only, so one device routes. It also fixes the port forwarding and UPnP "+
				"problems that break game voice chat and matchmaking.",
			f.CPEIP),
		Steps: []string{
			"Log in to the ISP modem and look for 'bridge mode', 'gateway function', 'IP passthrough' or 'modem only'.",
			"If the setting is greyed out or absent, the ISP has locked it. Call and ask them to put the modem in bridge mode; it is a standard request.",
			"After the change, reboot the modem and then your own router. Your router's WAN address should become your public address instead of a 192.168.x.x one.",
			"Run Scan route again. The extra private hop should disappear and the ladder gets shorter.",
			"If bridge mode is impossible, disable the modem's Wi-Fi and put your router in its DMZ. That is not a real bridge, but it removes the double firewall and stops devices joining the modem directly.",
		},
		Impact:     "One less NAT table and one less queue, and port forwarding starts working.",
		Confidence: Likely,
		Evidence:   []string{"private hop between you and the internet: " + f.CPEIP},
	}
}

// ruleWireless fires when the measured path starts on Wi-Fi.
func ruleWireless(f Facts) *Recommendation {
	if !f.Wireless || (f.GatewayP95 < 2 && f.GatewayLoss < 0.2) {
		return nil
	}
	return &Recommendation{
		ID:       "wireless",
		Priority: 20,
		Title:    "Test on a cable before chasing anything else",
		Why: fmt.Sprintf(
			"This machine reaches the gateway over Wi-Fi, and that hop shows %.1fms p95 with %.1f%% loss. "+
				"Wi-Fi is a shared medium with its own retry queue: one neighbouring network, a microwave "+
				"or a badly placed access point produces exactly this shape.",
			f.GatewayP95, f.GatewayLoss),
		Steps: []string{
			"Plug in an Ethernet cable and run the ladder again. If the spikes vanish, the air is the problem.",
			"Move to the 5 GHz or 6 GHz band, and set the access point to a channel nobody else uses.",
			"Check for retries in the access point's client list; a healthy client retries under a few percent.",
		},
		Impact:     "Removes an entire class of latency that no ISP change can touch.",
		Confidence: Likely,
		Evidence:   []string{fmtMs("gateway p95 over Wi-Fi", f.GatewayP95)},
	}
}

// ruleBloatNeeded points at the one measurement that is missing when the
// ladder already blames the ISP side. Without it the app cannot say how fast
// the uplink really is, so it cannot give the number that makes SQM advice
// usable.
func ruleBloatNeeded(f Facts) *Recommendation {
	if f.Bloat != nil {
		return nil
	}
	accessEpisodes := f.Verdicts[analyze.VerdictAccess] + f.Verdicts[analyze.VerdictUpstreamOfRouter] +
		f.Verdicts[analyze.VerdictCPE]
	if accessEpisodes == 0 {
		return nil
	}
	return &Recommendation{
		ID:       "run-bloat",
		Priority: 22,
		Title:    "Run the bufferbloat test before touching any settings",
		Why: "Episodes were attributed to the ISP side of your router, which is where an uplink " +
			"queue hides. The bufferbloat test locates that queue and measures your real upload " +
			"rate, which is the number a fix depends on. Guessing the rate makes the advice worse, " +
			"not better.",
		Steps: []string{
			"Press Run the test in the Bufferbloat panel. It saturates the link for about 20 seconds, so everything else will feel slow while it runs.",
			"When it finishes, the recommendation list replaces this card with the exact rate to set and the menu to set it in.",
			"Run it once at a busy time of day; that is when the queue actually forms.",
		},
		Impact:     "Turns a suspicion into a number you can act on.",
		Confidence: WorthChecking,
		Evidence:   []string{fmt.Sprintf("%d ISP-side episodes", accessEpisodes)},
	}
}

// ruleLineQuality asks for an ISP ticket only when the evidence is external
// and survives the TCP cross-check.
func ruleLineQuality(f Facts) *Recommendation {
	accessEpisodes := f.Verdicts[analyze.VerdictAccess] + f.Verdicts[analyze.VerdictUpstreamOfRouter]
	if accessEpisodes == 0 {
		// Loss without an episode is a single handshake failing. That is worth
		// one line in the report, not a support ticket, so wait for enough
		// samples before taking it seriously.
		if f.TCPLoss <= 1 || f.ElapsedSeconds < 60 {
			return nil
		}
	}

	loadPhrase := ""
	if f.Bloat != nil && f.Bloat.Error == "" {
		loadPhrase = " under load"
	}
	statusStep := "Open the modem's status page and note downstream/upstream SNR, power levels, and the FEC/CRC error counters. Rising uncorrected errors mean a physical line fault."
	if f.CPEIP != "" {
		statusStep = "On its status page, note downstream/upstream SNR, power levels, and the FEC/CRC error counters. Rising uncorrected errors mean a physical line fault."
	}
	steps := []string{
		statusStep,
		"Export the report from this app and attach it. It has timestamps, per-hop latency and packet loss — which is what a support agent needs to stop guessing.",
		"When you call, say: 'latency rises to X ms at p95" + loadPhrase + " while my gateway stays under 1 ms, and my modem shows N uncorrected errors.' That is a line fault, not a Wi-Fi complaint.",
	}
	if f.CPEIP != "" {
		steps = append([]string{"The modem is at " + f.CPEIP + " — its status page is usually the first thing behind the login."}, steps...)
	}

	confidence := Likely
	if f.TCPLoss > 2 && f.ElapsedSeconds >= 120 {
		confidence = High
	}
	ev := []string{}
	if accessEpisodes > 0 {
		ev = append(ev, fmt.Sprintf("%d ISP-side episodes", accessEpisodes))
	}
	if f.TCPLoss > 0 {
		ev = append(ev, fmtPct("TCP loss", f.TCPLoss))
	}
	why := "The degradation appears on the ISP side of your router, and the TCP cross-check did not " +
		"contradict it, so this is not a router deprioritising ping replies."
	if accessEpisodes == 0 {
		why = "Packet loss appeared in the TCP cross-check, which cannot be explained by a router " +
			"deprioritising ping replies. That makes it real loss rather than an ICMP artefact."
	}
	return &Recommendation{
		ID:         "line-quality",
		Priority:   40,
		Title:      "Gather modem evidence and open a ticket",
		Why:        why,
		Steps:      steps,
		Impact:     "This is the only path to a fix when the fault is on their line, and the report is what makes them act.",
		Confidence: confidence,
		Evidence:   ev,
	}
}

// rulePeriodic fires when episodes repeat on a schedule.
func rulePeriodic(f Facts) *Recommendation {
	if f.Periodicity == "" {
		return nil
	}
	return &Recommendation{
		ID:       "scheduled",
		Priority: 35,
		Title:    "Something on your network runs on a schedule",
		Why:      f.Periodicity,
		Steps: []string{
			"Check cloud backup and photo sync clients first: Backblaze, OneDrive, iCloud, Google Photos and Synology Drive all upload in bursts.",
			"Then cameras and their NVR: a 4K camera streaming off-site will fill a 10 Mbps uplink on its own.",
			"Then game launchers and console updates, which upload and download while nobody is looking.",
			"Run the app with the suspect paused for one interval. If the episodes stop, you have your answer.",
		},
		Impact:     "Often removes the spikes entirely, with no hardware change and no ISP call.",
		Confidence: Likely,
		Evidence:   []string{"episode spacing is regular, not random"},
	}
}

// ruleIcmpArtifact tells the user not to chase something that is not real.
func ruleIcmpArtifact(f Facts) *Recommendation {
	if f.ICMPLoss <= 5 || f.TCPLoss >= 1 {
		return nil
	}
	return &Recommendation{
		ID:       "icmp-artifact",
		Priority: 70,
		Title:    "Ignore the ping loss at the public anchors",
		Why: fmt.Sprintf(
			"ICMP reported up to %.0f%% loss while TCP reported %.1f%%. Routers cannot deprioritise a "+
				"TCP handshake, so this is rate limiting on the ping reply path — not loss that affects "+
				"your game traffic.",
			f.ICMPLoss, f.TCPLoss),
		Steps: []string{
			"Do not report this to your ISP; it will send you down the wrong path.",
			"Weight the TCP figures when you read the ladder.",
			"If real loss ever appears, TCP loss will move with it.",
		},
		Impact:     "Saves a support call and a wasted evening.",
		Confidence: High,
		Evidence:   []string{fmtPct("ICMP loss", f.ICMPLoss), fmtPct("TCP loss", f.TCPLoss)},
	}
}

// ruleGameContext fires when a known game is running. It reframes the verdict
// for the moment a gamer feels pain: "whose fault is the lag?" gets answered
// in the context of the match, not as an abstract network statistic.
func ruleGameContext(f Facts) *Recommendation {
	if f.GameActive == "" {
		return nil
	}
	accessEpisodes := f.Verdicts[analyze.VerdictAccess] + f.Verdicts[analyze.VerdictUpstreamOfRouter]
	localEpisodes := f.Verdicts[analyze.VerdictLocal]
	wireBad := accessEpisodes > 0 || f.TCPLoss > 1
	localBad := localEpisodes > 0 || f.GatewayP95 > 3

	if wireBad && !localBad {
		return &Recommendation{
			ID:       "game-wire",
			Priority: 60,
			Title:    fmt.Sprintf("%s is stuttering because of the line, not your PC", f.GameActive),
			Why: fmt.Sprintf(
				"Episodes landed on the access segment while you were playing %s. "+
					"That is the ISP or the last mile — not your machine, not the game server.",
				f.GameActive),
			Steps: []string{
				"Note the episode timestamps; they line up with when the rubber-banding happened.",
				"If it repeats every match at the same time of day, run the bufferbloat test during that window.",
				"Open an ISP ticket with the exported report — the episodes are timestamped evidence.",
			},
			Impact:     "Stops you blaming your PC or the game for a line problem.",
			Confidence: Likely,
			Evidence:   []string{fmt.Sprintf("playing %s", f.GameActive), fmt.Sprintf("%d access-segment episode(s)", accessEpisodes)},
		}
	}

	if localBad && !wireBad {
		return &Recommendation{
			ID:       "game-local",
			Priority: 60,
			Title:    fmt.Sprintf("%s stutters are coming from your own network", f.GameActive),
			Why: fmt.Sprintf(
				"Episodes landed on the local segment while you were playing %s. "+
					"The internet is fine; the problem is between this PC and the gateway.",
				f.GameActive),
			Steps: []string{
				"Switch to a wired connection for the next match and compare.",
				"Close bandwidth-hungry background apps (Steam updates, cloud sync, browser with many tabs).",
				"If it persists on a different cable and port, check the NIC driver and power-saving settings.",
			},
			Impact:     "Fixes the stutter without touching the internet at all.",
			Confidence: Likely,
			Evidence:   []string{fmt.Sprintf("playing %s", f.GameActive), fmt.Sprintf("%d local-segment episode(s)", localEpisodes)},
		}
	}

	// Game is running but no episodes have been attributed to a segment yet.
	if f.BadSeconds == 0 {
		return &Recommendation{
			ID:       "game-clean",
			Priority: 85,
			Title:    fmt.Sprintf("%s is running and the line is clean so far", f.GameActive),
			Why: "No latency episodes have been recorded while you were playing. " +
				"If the game still stutters, the cause is not the network path — " +
				"look at the game server, your CPU/GPU, or in-game settings.",
			Steps: []string{
				"Keep this window open during the match; episodes are timestamped so you can correlate.",
				"If stuttering happens with no episode here, check the game server region and your PC's frame times.",
			},
			Impact:     "Saves you from chasing a network problem that isn't there.",
			Confidence: High,
			Evidence:   []string{fmt.Sprintf("playing %s", f.GameActive), fmt.Sprintf("%ds measured, no episodes", f.ElapsedSeconds)},
		}
	}

	return nil
}

// ruleAllClear is the positive result: it is information too.
func ruleAllClear(f Facts) *Recommendation {
	if f.Bloat == nil || f.Bloat.Error != "" || f.Bloat.Upstream {
		return nil
	}
	if f.Bloat.Grade != "A" && f.Bloat.Grade != "B" {
		return nil
	}
	// A good bufferbloat grade does not overrule a bad gateway or a real
	// ISP-side fault: those were measured too, and saying "nothing to fix"
	// next to a ticket recommendation would discredit both.
	accessEpisodes := f.Verdicts[analyze.VerdictAccess] + f.Verdicts[analyze.VerdictUpstreamOfRouter]
	if f.GatewayP95 > 3 || f.GatewayLoss >= 0.5 || accessEpisodes > 0 || f.TCPLoss > 1 {
		return nil
	}
	return &Recommendation{
		ID:       "all-clear",
		Priority: 90,
		Title:    "Nothing to fix: the line held up under load",
		Why: "Latency stayed inside its normal range both idle and while the link was saturated, " +
			"and your gateway never moved. That is what a healthy connection looks like.",
		Steps: []string{
			"If games still stutter, measure from the machine that plays, and check whether the stutter lines up with an episode here.",
			"A problem that only shows in-game and never on the wire is usually CPU, GPU or the game server.",
		},
		Impact:     "You can stop looking at the network.",
		Confidence: High,
		Evidence:   []string{"bufferbloat grade " + f.Bloat.Grade, fmtMs("p95 under load", anchorAddedP95(f.Bloat))},
	}
}

// ruleNothingYet is the honest answer when there is not enough evidence.
func ruleNothingYet(f Facts) *Recommendation {
	ranClean := f.Bloat != nil && f.Bloat.Error == ""
	if ranClean || f.BadSeconds > 0 || f.ElapsedSeconds < 300 {
		return nil
	}
	return &Recommendation{
		ID:       "measure-later",
		Priority: 95,
		Title:    "Leave it running until it happens",
		Why: "Nothing has degraded yet, and a clean five minutes does not prove much: the spikes you " +
			"notice are intermittent by nature. This app is built to be left running.",
		Steps: []string{
			"Leave the window open while you play or work.",
			"When it stutters, glance at the clock. Episodes are timestamped, so you can match them to the moment you felt it.",
			"If a whole session passes with no episode while the game stutters, the cause is not the network path — look at the game server, or the PC.",
			"Run the bufferbloat test once in the evening when the house is busy; that is when an uplink queue actually forms.",
		},
		Impact:     "Turns 'it lags sometimes' into evidence you can act on.",
		Confidence: High,
		Evidence:   []string{fmt.Sprintf("%ds measured, nothing degraded", f.ElapsedSeconds)},
	}
}

// ---- helpers ----

func anchorAddedP95(r *loadtest.Result) float64 {
	var worst float64
	for _, row := range r.Rows {
		if row.Local {
			continue
		}
		if row.AddedP95 > worst {
			worst = row.AddedP95
		}
	}
	return worst
}

func gatewayLoadP95(r *loadtest.Result) float64 {
	for _, row := range r.Rows {
		if row.Local {
			return row.LoadP95
		}
	}
	return 0
}

func ms(v float64) string {
	if v < 10 {
		return fmt.Sprintf("%.1fms", v)
	}
	return fmt.Sprintf("%.0fms", v)
}

func fmtMs(label string, v float64) string { return label + " " + ms(v) }

func fmtPct(label string, v float64) string {
	return fmt.Sprintf("%s %.1f%%", label, v)
}
