package analyze

import (
	"testing"
	"time"
)

var testOrder = []Target{
	{Name: "gw", Kind: KindLocal},
	{Name: "cpe", Kind: KindCPE},
	{Name: "hop1", Kind: KindAccess},
	{Name: "cloudflare", Kind: KindAnchor},
	{Name: "google", Kind: KindAnchor},
}

// gen builds samples at 5 per second. f returns the latency in ms for a target
// in a given second; a negative value means the probe was lost.
func gen(order []Target, seconds int, f func(name string, sec int) float64) []Sample {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var out []Sample
	for s := 0; s < seconds; s++ {
		for i := 0; i < 5; i++ {
			ts := base.Add(time.Duration(s)*time.Second + time.Duration(i)*200*time.Millisecond)
			for _, t := range order {
				ms := f(t.Name, s)
				s := Sample{T: ts.UnixNano(), Target: t.Name, RTT: -1}
				if ms >= 0 {
					s.RTT = int64(ms * 1000)
				}
				out = append(out, s)
			}
		}
	}
	return out
}

// baseline returns the healthy latency for each rung.
func baseline(name string) float64 {
	switch name {
	case "gw":
		return 0.4
	case "cpe":
		return 1.0
	case "hop1":
		return 18
	case "cloudflare":
		return 40
	case "google":
		return 42
	}
	return 30
}

func TestCleanLinkProducesNoEpisodes(t *testing.T) {
	samples := gen(testOrder, 60, func(name string, sec int) float64 {
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	if len(r.Episodes) != 0 {
		t.Fatalf("expected no episodes, got %d", len(r.Episodes))
	}
	if r.BadSeconds != 0 {
		t.Fatalf("expected 0 bad seconds, got %d", r.BadSeconds)
	}
}

func TestGatewaySpikeBlamesLocal(t *testing.T) {
	samples := gen(testOrder, 40, func(name string, sec int) float64 {
		spiking := sec >= 10 && sec < 13
		if spiking {
			switch name {
			case "gw":
				return 120
			case "cpe":
				return 125
			case "hop1":
				return 150
			default:
				return 190
			}
		}
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	if len(r.Episodes) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(r.Episodes))
	}
	if got := r.Episodes[0].Verdict; got != VerdictLocal {
		t.Fatalf("expected %s, got %s (culprit %q)", VerdictLocal, got, r.Episodes[0].Culprit)
	}
}

func TestISPGatewaySpikeBlamesCPE(t *testing.T) {
	samples := gen(testOrder, 40, func(name string, sec int) float64 {
		spiking := sec >= 10 && sec < 13
		if spiking {
			switch name {
			case "gw":
				return 0.4
			case "cpe":
				return 90
			case "hop1":
				return 110
			default:
				return 150
			}
		}
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	if len(r.Episodes) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(r.Episodes))
	}
	if got := r.Episodes[0].Verdict; got != VerdictCPE {
		t.Fatalf("expected %s, got %s (culprit %q)", VerdictCPE, got, r.Episodes[0].Culprit)
	}
}

func TestAccessHopSpikeBlamesISP(t *testing.T) {
	samples := gen(testOrder, 40, func(name string, sec int) float64 {
		spiking := sec >= 10 && sec < 13
		if spiking {
			switch name {
			case "gw":
				return 0.4
			case "cpe":
				return 1.0
			case "hop1":
				return 95
			default:
				return 130
			}
		}
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	if len(r.Episodes) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(r.Episodes))
	}
	if got := r.Episodes[0].Verdict; got != VerdictAccess {
		t.Fatalf("expected %s, got %s (culprit %q)", VerdictAccess, got, r.Episodes[0].Culprit)
	}
}

func TestUpstreamSpikeBlamesTransit(t *testing.T) {
	samples := gen(testOrder, 40, func(name string, sec int) float64 {
		spiking := sec >= 10 && sec < 13
		if spiking {
			switch name {
			case "gw":
				return 0.4
			case "cpe":
				return 1.0
			case "hop1":
				return 18
			default:
				return 220
			}
		}
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	if len(r.Episodes) != 1 {
		t.Fatalf("expected 1 episode, got %d", len(r.Episodes))
	}
	if got := r.Episodes[0].Verdict; got != VerdictUpstream {
		t.Fatalf("expected %s, got %s (culprit %q)", VerdictUpstream, got, r.Episodes[0].Culprit)
	}
}

func TestUnresponsiveHopIsExcluded(t *testing.T) {
	samples := gen(testOrder, 30, func(name string, sec int) float64 {
		if name == "hop1" {
			return -1 // filters ICMP entirely
		}
		if sec >= 10 && sec < 12 && (name == "cloudflare" || name == "google") {
			return 200
		}
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	for _, n := range r.Notes {
		if n == "" {
			continue
		}
		if len(n) > 0 && (contains(n, "hop1") && contains(n, "excluded")) {
			return // found the exclusion note
		}
	}
	t.Fatalf("expected a note excluding hop1, got %v", r.Notes)
}

// TestLossIsTreatedAsFault verifies that packet loss alone, without a latency
// rise, still produces an episode and is attributed.
func TestLossIsTreatedAsFault(t *testing.T) {
	samples := gen(testOrder, 40, func(name string, sec int) float64 {
		if sec >= 10 && sec < 13 {
			switch name {
			case "gw", "cpe", "hop1":
				return baseline(name)
			default:
				return -1 // anchors drop entirely
			}
		}
		return baseline(name)
	})
	r := Build(samples, testOrder, DefaultOptions())
	if len(r.Episodes) == 0 {
		t.Fatal("expected an episode for anchor loss")
	}
	if !r.Episodes[0].Lossy {
		t.Errorf("expected episode to be marked lossy")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
