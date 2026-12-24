package gameproc

import (
	"strings"
	"testing"
)

// TestPresetsReferenceRegisteredGames is the consistency guard for the
// registry: a preset may only point at a game the app actually recognises,
// so the picker can never offer a game whose match would never fire.
func TestPresetsReferenceRegisteredGames(t *testing.T) {
	known := map[string]bool{}
	for _, e := range registry {
		known[e.display] = true
	}
	seen := map[string]bool{}
	for _, p := range Presets {
		if !known[p.Game] {
			t.Errorf("preset %q references unknown game %q", p.Label, p.Game)
		}
		if p.Host == "" || strings.ContainsAny(p.Host, " \t\r\n/\\") {
			t.Errorf("preset %q has invalid host %q", p.Label, p.Host)
		}
		if p.Label == "" || len(p.Label) > 32 || strings.ContainsAny(p.Label, " \t\r\n/\\") {
			t.Errorf("preset %q has invalid label %q", p.Game, p.Label)
		}
		if len(p.Note) < 10 {
			t.Errorf("preset %q has a note too thin to be honest: %q", p.Game, p.Note)
		}
		key := p.Game + "|" + p.Host
		if seen[key] {
			t.Errorf("duplicate preset %q", key)
		}
		seen[key] = true
	}
}

// TestPresetsFor checks the exact-match lookup: known games get their
// endpoints, games excluded for a reason get nothing, unknown names too.
func TestPresetsFor(t *testing.T) {
	got := PresetsFor("VALORANT")
	if len(got) != 1 || got[0].Host != "valorant.com" {
		t.Errorf("PresetsFor(VALORANT) = %+v, want one valorant.com preset", got)
	}
	// Fortnite is recognised but has no verified endpoint (ICMP blocked):
	// it must not gain a preset by accident.
	if got := PresetsFor("Fortnite"); len(got) != 0 {
		t.Errorf("PresetsFor(Fortnite) = %+v, want none", got)
	}
	if got := PresetsFor("Nobody"); len(got) != 0 {
		t.Errorf("PresetsFor(Nobody) = %+v, want none", got)
	}
	// The two CS entries point at the same verified host and both return.
	if got := PresetsFor("Counter-Strike 2"); len(got) != 1 {
		t.Errorf("PresetsFor(Counter-Strike 2) = %+v, want one preset", got)
	}
}
