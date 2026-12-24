package gameproc

// Preset is one curated, verified public endpoint offered as the path to a
// known game's infrastructure. It is deliberately NOT the game server itself:
// game servers do not have stable public addresses, and a target labelled
// "the game server" would be a false claim. What the preset measures is the
// path to the game vendor's public site, which is the closest honest proxy:
// the same kind of anchor the default ladder uses (Cloudflare, Google), but
// pointed at the vendor.
//
// Every entry below was verified from a real network before listing: the
// hostname resolved, ICMP echoed and TCP/443 connected. Anything that fails
// the bar is left out on purpose - see the exclusions in the Presets comment.
type Preset struct {
	Game  string `json:"game"`  // must match a registry display name
	Label string `json:"label"` // ladder label when picked; letters, digits, - and _ only
	Host  string `json:"host"`  // verified public hostname
	Note  string `json:"note"`  // honest framing of what this endpoint is
}

// Presets is the curated, verified set of game-path endpoints.
//
// Excluded, deliberately:
//   - League of Legends -> leagueoflegends.com: ICMP blocked (5/5 loss)
//   - Fortnite -> epicgames.com: ICMP blocked (5/5 loss)
//   - Overwatch 2 -> overwatch.com: ICMP blocked (5/5 loss)
//
// TCP/443 answered on all three, but the ladder measures ICMP first and the
// TCP fallback cannot help a target that never answers, so they are not
// offered. Custom targets cover anything this list does not.
var Presets = []Preset{
	{"VALORANT", "valorant", "valorant.com", "valorant.com - Riot's public site; the matchmaking server is not publicly addressable"},
	{"Counter-Strike 2", "cs2", "counter-strike.net", "counter-strike.net - Valve's public site"},
	{"Counter-Strike: Global Offensive", "csgo", "counter-strike.net", "counter-strike.net - Valve's public site"},
	{"Minecraft", "minecraft", "minecraft.net", "minecraft.net - Mojang's public site"},
	{"Dota 2", "dota2", "steamcommunity.com", "steamcommunity.com - Valve's public site"},
	{"Apex Legends", "apex", "apexlegends.com", "apexlegends.com - EA's public site"},
	{"Call of Duty: Warzone", "warzone", "warzone.com", "warzone.com - Activision's public site"},
	{"Rust", "rust", "facepunch.com", "facepunch.com - Facepunch's public site"},
	{"Rocket League", "rocket-league", "rocketleague.com", "rocketleague.com - Psyonix's public site"},
	{"osu!", "osu", "osu.ppy.sh", "osu.ppy.sh - ppy's public site"},
}

// PresetsFor returns the preset(s) for a display-named game, or nil when the
// game has no verified endpoint. Matching is by exact display name - the
// same string the registry uses - so a renamed entry cannot silently match.
func PresetsFor(game string) []Preset {
	var out []Preset
	for _, p := range Presets {
		if p.Game == game {
			out = append(out, p)
		}
	}
	return out
}
