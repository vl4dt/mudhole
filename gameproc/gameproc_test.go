package gameproc

import (
	"errors"
	"testing"
	"time"
)

func TestMatchName(t *testing.T) {
	cases := []struct {
		exe     string
		display string
		ok      bool
	}{
		{"VALORANT-Win64-Shipping.exe", "VALORANT", true},
		{"valorant-win64-shipping.exe", "VALORANT", true},
		{"cs2.exe", "Counter-Strike 2", true},
		{"CSGO.exe", "Counter-Strike: Global Offensive", true},
		{"Rust.exe", "Rust", true},
		{"RocketLeague.exe", "Rocket League", true},
		{"FortniteClient-Win64-Shipping.exe", "Fortnite", true}, // UE shipping exe IS the game process
		{"Apex.exe", "Apex Legends", true},
		{"ApexLauncher.exe", "", false},                       // launcher open is not a match
		{"Warzone.exe", "Call of Duty: Warzone", true},
		{"LeagueClient.exe", "League of Legends", true},
		{"dota2.exe", "Dota 2", true},
		{"Minecraft.Windows.exe", "Minecraft", true},
		{"osu!.exe", "osu!", true},
		{"OWClient.exe", "Overwatch 2", true},
		{"explorer.exe", "", false},
		{"steam.exe", "", false}, // the store client is not a game
		{"rust-analyzer.exe", "", false}, // exact match only: a Rust toolchain binary is not Rust the game
		{"  CS2.EXE ", "Counter-Strike 2", true}, // whitespace and case are normalised
	}
	for _, c := range cases {
		got, ok := matchName(c.exe)
		if ok != c.ok || (ok && got != c.display) {
			t.Errorf("matchName(%q) = (%q, %v), want (%q, %v)", c.exe, got, ok, c.display, c.ok)
		}
	}
}

func TestPollDetectsAndTracksSince(t *testing.T) {
	tr := New()
	tr.SetLister(func() ([]string, error) {
		return []string{"explorer.exe", "VALORANT-Win64-Shipping.exe", "chrome.exe"}, nil
	})

	games, err := tr.Poll()
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(games) != 1 || games[0].Name != "VALORANT" || games[0].Exe != "valorant-win64-shipping" {
		t.Fatalf("Poll = %+v, want one VALORANT entry", games)
	}
	before := time.Now()
	if games[0].Since < before.Add(-time.Second).Unix() || games[0].Since > before.Unix()+1 {
		t.Errorf("Since = %d, want ~now (%d)", games[0].Since, before.Unix())
	}

	// A second poll while still running must keep the original first-seen time.
	time.Sleep(20 * time.Millisecond)
	again, _ := tr.Poll()
	if len(again) != 1 || again[0].Since != games[0].Since {
		t.Errorf("second Poll Since = %d, want unchanged %d", again[0].Since, games[0].Since)
	}

	// The game closes: it is no longer reported.
	tr.SetLister(func() ([]string, error) { return []string{"explorer.exe"}, nil })
	gone, _ := tr.Poll()
	if len(gone) != 0 {
		t.Errorf("after close, Poll = %+v, want none", gone)
	}
}

func TestDuringStampsEpisodes(t *testing.T) {
	tr := New()
	tr.SetLister(func() ([]string, error) { return []string{"cs2.exe"}, nil })
	games, err := tr.Poll()
	if err != nil || len(games) != 1 {
		t.Fatalf("Poll = %+v, %v", games, err)
	}
	now := time.Now()

	// A window overlapping the poll must be stamped with the game's name.
	name, ok := tr.During(now.Add(-time.Second), now.Add(time.Second))
	if !ok || name != "Counter-Strike 2" {
		t.Errorf("During(around poll) = (%q, %v), want (Counter-Strike 2, true)", name, ok)
	}

	// A window entirely before any poll is unknown, not "clean".
	if _, ok := tr.During(now.Add(-time.Hour), now.Add(-time.Minute)); ok {
		t.Error("During(before first poll) = true, want false")
	}

	// A failed poll records no tick: a window well after the last successful
	// tick must not be stamped. We wait 1s so the window is unambiguously
	// past any recorded tick's timestamp.
	time.Sleep(time.Second)
	tr.SetLister(func() ([]string, error) { return nil, errors.New("snapshot failed") })
	if _, err := tr.Poll(); err == nil {
		t.Fatal("Poll with failing lister returned nil error")
	}
	failedAt := time.Now()
	if name, ok := tr.During(failedAt.Add(-100*time.Millisecond), failedAt.Add(100*time.Millisecond)); ok {
		t.Errorf("During(failed poll window) = (%q, true), want false", name)
	}
}
