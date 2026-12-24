// Package gameproc knows which game, if any, is running on this machine.
//
// It exists so the app can say "this happened while you were playing X" at
// the moment a gamer feels pain, instead of making them correlate timestamps
// by hand. Detection is deliberately conservative: only executable names in
// the curated registry below count as games. A launcher left open is not a
// match, and an unknown process is never guessed at — a wrong "you were
// playing" claim would cost more trust than a missed one earns.
//
// The same registry will carry game-server regions when presets land; keep
// entries minimal-fact (display name plus executable names) so that step is
// a data change, not a code change.
package gameproc

import "strings"

// Game is one detected game process.
type Game struct {
	Name  string `json:"name"` // display name, e.g. "VALORANT"
	Exe   string `json:"exe"`  // matched executable name, lowercase without extension
	Since int64  `json:"since"` // unix seconds the tracker first saw it
}

// entry is one known game. match is the executable name without its .exe
// suffix, lowercased; prefix matches anything that starts with it.
type entry struct {
	display string
	prefix  bool
	match   string
}

// registry is the curated list of games this build recognises. It is small on
// purpose: every entry is a claim the app will make to the user, and the list
// is meant to grow one title at a time as presets for each game are added.
var registry = []entry{
	{"VALORANT", true, "valorant"},            // VALORANT-Win64-Shipping.exe
	{"Counter-Strike 2", false, "cs2"},        // cs2.exe
	{"Counter-Strike: Global Offensive", false, "csgo"},
	{"Rust", false, "rust"},                   // Steam's rust.exe
	{"Rocket League", false, "rocketleague"},
	{"Fortnite", true, "fortniteclient"}, // FortniteClient-Win64-Shipping.exe
	{"Apex Legends", false, "apex"},           // Apex.exe; the launcher is not matched
	{"Call of Duty: Warzone", true, "warzone"},
	{"League of Legends", false, "leagueclient"}, // LeagueClient.exe is the game process
	{"Dota 2", false, "dota2"},
	{"Minecraft", true, "minecraft"},
	{"osu!", false, "osu!"},
	{"osu!", false, "osu"},
	{"Overwatch 2", false, "owclient"},
}

// matchName reports whether a running executable belongs to a known game.
// The input is the raw process name; it is normalised here so callers never
// have to think about case or the .exe suffix.
func matchName(exe string) (string, bool) {
	base := strings.ToLower(strings.TrimSpace(exe))
	if i := strings.LastIndex(base, "."); i >= 0 {
		base = base[:i]
	}
	for _, e := range registry {
		if e.prefix {
			if strings.HasPrefix(base, e.match) {
				return e.display, true
			}
		} else if base == e.match {
			return e.display, true
		}
	}
	return "", false
}
