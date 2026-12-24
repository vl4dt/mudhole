package advice

import (
	"strings"
	"testing"

	"github.com/vl4dt/mudhole/analyze"
	"github.com/vl4dt/mudhole/loadtest"
)

func ids(recs []Recommendation) []string {
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.ID
	}
	return out
}

func find(recs []Recommendation, id string) *Recommendation {
	for i := range recs {
		if recs[i].ID == id {
			return &recs[i]
		}
	}
	return nil
}

func has(recs []Recommendation, id string) bool { return find(recs, id) != nil }

func TestEmptyFactsStayQuiet(t *testing.T) {
	if got := Recommend(Facts{}); len(got) != 0 {
		t.Fatalf("a fresh session must not prescribe anything, got %v", ids(got))
	}
}

func TestNothingYetAfterFiveCleanMinutes(t *testing.T) {
	recs := Recommend(Facts{ElapsedSeconds: 400})
	if !has(recs, "measure-later") {
		t.Fatalf("expected the measure-later advice, got %v", ids(recs))
	}
	if len(recs) != 1 {
		t.Fatalf("nothing else is justified, got %v", ids(recs))
	}
}

func TestLocalSegmentComesFirst(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		GatewayP95:     41,
		GatewayLoss:    2.5,
	})
	r := find(recs, "local-segment")
	if r == nil {
		t.Fatalf("expected local-segment, got %v", ids(recs))
	}
	if recs[0].ID != "local-segment" {
		t.Fatalf("the local fault must be first, got %v", ids(recs))
	}
	if r.Confidence != High {
		t.Fatalf("gateway p95 of 41ms is not thin evidence, got %q", r.Confidence)
	}
	if !strings.Contains(r.Why, "41.0ms") {
		t.Fatalf("the explanation must cite the measurement: %q", r.Why)
	}
}

func TestHostDelayIsNamedInMilliseconds(t *testing.T) {
	recs := Recommend(Facts{ElapsedSeconds: 600, HostDelay: 12.4})
	r := find(recs, "host-delay")
	if r == nil {
		t.Fatalf("expected host-delay, got %v", ids(recs))
	}
	if !strings.Contains(r.Title, "12ms") {
		t.Fatalf("title should say how much time is lost: %q", r.Title)
	}
	if !strings.Contains(strings.Join(r.Steps, " "), "driver") {
		t.Fatal("the steps should point at the driver")
	}
}

func bloat(up float64, upstream bool, grade string, anchorAdded float64) *loadtest.Result {
	return &loadtest.Result{
		UpMbps:   up,
		DownMbps: 380,
		Grade:    grade,
		Upstream: upstream,
		Rows: []loadtest.Row{
			{Name: "gw", Local: true, IdleP95: 0.6, LoadP95: 0.7, AddedP95: 0.1},
			{Name: "hop1", IdleP95: 12, LoadP95: 12 + anchorAdded, AddedP95: anchorAdded},
		},
	}
}

func TestSQMNamesTheUniFiMenuAndTheRate(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		GatewayP95:     0.6,
		GatewayVendor:  "ubiquiti",
		GatewayName:    "Ubiquiti",
		DoubleNAT:      true,
		CPEIP:          "192.168.40.1",
		Bloat:          bloat(10, true, "C", 117),
	})
	r := find(recs, "sqm")
	if r == nil {
		t.Fatalf("expected sqm, got %v", ids(recs))
	}
	if !strings.Contains(r.Title, "8 Mbps") {
		t.Fatalf("10 Mbps of measured upload should be shaped to 8: %q", r.Title)
	}
	steps := strings.Join(r.Steps, "\n")
	if !strings.Contains(steps, "Smart Queues") {
		t.Fatalf("Ubiquiti hardware should get the real menu name:\n%s", steps)
	}
	if !strings.Contains(steps, "8 Mbps") {
		t.Fatalf("the step must carry the number, not just the idea:\n%s", steps)
	}
	if r.Confidence != High {
		t.Fatalf("an upstream queue is strong evidence, got %q", r.Confidence)
	}
	if !has(recs, "double-nat") {
		t.Fatalf("the second router is in the path and should be named, got %v", ids(recs))
	}
}

func TestSQMUnknownVendorStaysVendorNeutral(t *testing.T) {
	recs := Recommend(Facts{ElapsedSeconds: 600, Bloat: bloat(20, true, "D", 180)})
	r := find(recs, "sqm")
	if r == nil {
		t.Fatalf("expected sqm, got %v", ids(recs))
	}
	if strings.Contains(strings.Join(r.Steps, " "), "UniFi") {
		t.Fatal("must not invent a vendor")
	}
}

func TestSQMDoesNotFireWhenOnlyDownloadQueues(t *testing.T) {
	// A local queue with a healthy grade is a different problem; shaping the
	// uplink would not touch it and the advice would be wrong.
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		Bloat:          bloat(100, false, "B", 20),
	})
	if has(recs, "sqm") {
		t.Fatalf("must not prescribe SQM for a downstream queue: %v", ids(recs))
	}
}

func TestAllClearWhenLoadIsHandled(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		GatewayP95:     0.5,
		Bloat:          bloat(100, false, "A", 8),
	})
	if !has(recs, "all-clear") {
		t.Fatalf("expected all-clear, got %v", ids(recs))
	}
	if has(recs, "sqm") || has(recs, "measure-later") {
		t.Fatalf("a healthy result must not carry contradictory advice: %v", ids(recs))
	}
}

func TestAllClearSuppressedByAccessFault(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		Bloat:          bloat(100, false, "A", 8),
		Verdicts:       map[analyze.Verdict]int{analyze.VerdictAccess: 2},
	})
	if has(recs, "all-clear") {
		t.Fatalf("cannot call it clear while a ticket is justified: %v", ids(recs))
	}
	if !has(recs, "line-quality") {
		t.Fatalf("expected line-quality, got %v", ids(recs))
	}
}

func TestAllClearSuppressedByBadGateway(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		GatewayP95:     30,
		Bloat:          bloat(100, false, "A", 8),
	})
	if has(recs, "all-clear") {
		t.Fatalf("a slow gateway is not a clean result: %v", ids(recs))
	}
}

func TestDoubleNATEvidenceIncludesTheAddress(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		CPEIP:          "192.168.40.1",
		DoubleNAT:      true,
	})
	r := find(recs, "double-nat")
	if r == nil {
		t.Fatalf("expected double-nat, got %v", ids(recs))
	}
	if !strings.Contains(r.Why, "192.168.40.1") {
		t.Fatalf("the address is the evidence: %q", r.Why)
	}
}

func TestIcmpArtifactSuppressesTheTicket(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		ICMPLoss:       20,
		TCPLoss:        0.4,
	})
	if !has(recs, "icmp-artifact") {
		t.Fatalf("expected icmp-artifact, got %v", ids(recs))
	}
	if has(recs, "line-quality") {
		t.Fatalf("must not send the user to the ISP for filtered pings: %v", ids(recs))
	}
}

func TestRealTCPLossAsksForATicket(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		TCPLoss:        3.2,
		ICMPLoss:       4,
	})
	r := find(recs, "line-quality")
	if r == nil {
		t.Fatalf("expected line-quality, got %v", ids(recs))
	}
	if r.Confidence != High {
		t.Fatalf("3.2%% TCP loss is hard evidence, got %q", r.Confidence)
	}
	if has(recs, "icmp-artifact") {
		t.Fatalf("real loss is not an artefact: %v", ids(recs))
	}
}

func TestEarlyTCPLossWaitsForMoreSamples(t *testing.T) {
	recs := Recommend(Facts{ElapsedSeconds: 40, TCPLoss: 5})
	if has(recs, "line-quality") {
		t.Fatalf("40 seconds is not enough to call the line faulty: %v", ids(recs))
	}
}

func TestAccessEpisodesAloneJustifyTheTicket(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		Verdicts:       map[analyze.Verdict]int{analyze.VerdictAccess: 3},
	})
	r := find(recs, "line-quality")
	if r == nil {
		t.Fatalf("expected line-quality, got %v", ids(recs))
	}
	if r.Confidence != Likely {
		t.Fatalf("without TCP loss this is likely, not certain, got %q", r.Confidence)
	}
}

func TestOrderingByReturnOnEffort(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		GatewayP95:     40,
		Periodicity:    "episodes every 15 minutes",
		Verdicts:       map[analyze.Verdict]int{analyze.VerdictAccess: 2},
	})
	got := ids(recs)
	want := []string{"local-segment", "run-bloat", "scheduled", "line-quality"}
	for i := range want {
		if i >= len(got) || got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

func TestBloatNeededBeforeASettingsChange(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		Verdicts:       map[analyze.Verdict]int{analyze.VerdictUpstreamOfRouter: 1},
	})
	r := find(recs, "run-bloat")
	if r == nil {
		t.Fatalf("expected run-bloat, got %v", ids(recs))
	}
	if has(recs, "sqm") {
		t.Fatalf("must not invent an upload rate: %v", ids(recs))
	}
	if r.Confidence != WorthChecking {
		t.Fatalf("a prompt to measure is worth checking, got %q", r.Confidence)
	}
}

func TestWirelessIsFlagged(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 600,
		Wireless:       true,
		GatewayP95:     9,
		GatewayLoss:    1,
	})
	if !has(recs, "wireless") {
		t.Fatalf("expected wireless, got %v", ids(recs))
	}
}

func TestFailedBloatRunStillAllowsMeasureLater(t *testing.T) {
	recs := Recommend(Facts{
		ElapsedSeconds: 900,
		Bloat:          &loadtest.Result{Error: "no usable vantage points"},
	})
	if !has(recs, "measure-later") {
		t.Fatalf("a failed test is not a clean result: %v", ids(recs))
	}
}
