package gameproc

import (
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// pollInterval is how often the app asks for a fresh process snapshot.
	// Five seconds is well inside the resolution an episode needs: an episode
	// shorter than that is already below what the analysis can resolve.
	pollInterval = 5 * time.Second

	// seenGrace keeps a game marked as running briefly after its process
	// disappears, so a slow enumeration cannot flicker the UI mid-match.
	seenGrace = 30 * time.Second

	// maxTicks bounds the activity history. At five-second ticks that is forty
	// minutes, which covers the Pro chart window and then some.
	maxTicks = 480
)

// tick is one poll: what was running at that instant.
type tick struct {
	ts    time.Time
	games []string // display names, empty when nothing matched
}

// Tracker polls the process table on the platform's schedule and remembers
// both what is running now and what was running recently, so episodes can be
// stamped after the fact. It is safe for concurrent use.
type Tracker struct {
	mu     sync.Mutex
	seen   map[string]time.Time // exe (lowercase, no extension) -> first seen
	ticks  []tick
	lister func() ([]string, error)
}

// New returns a tracker with no history. Callers poll it on their own timer;
// the interval is exported so the app and any future overlay share one pace.
func New() *Tracker {
	return &Tracker{seen: make(map[string]time.Time), lister: listProcesses}
}

// SetLister replaces the process source. Tests use it to feed a synthetic
// table; production code never does.
func (t *Tracker) SetLister(f func() ([]string, error)) {
	t.mu.Lock()
	t.lister = f
	t.mu.Unlock()
}

// PollInterval is the recommended polling cadence.
func PollInterval() time.Duration { return pollInterval }

// Poll takes one process snapshot and returns the games currently running,
// oldest first-seen first. The error, when non-nil, means the snapshot failed
// (for example the process table could not be read); no tick is recorded in
// that case, so an episode overlapping a failed poll is simply unmarked.
func (t *Tracker) Poll() ([]Game, error) {
	t.mu.Lock()
	lister := t.lister
	t.mu.Unlock()

	exes, err := lister()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()

	active := make(map[string]bool, len(exes))
	var games []Game
	for _, exe := range exes {
		display, ok := matchName(exe)
		if !ok {
			continue
		}
		key := normExe(exe)
		active[key] = true
		since, seen := t.seen[key]
		if !seen {
			since = now
			t.seen[key] = since
		}
		games = append(games, Game{Name: display, Exe: key, Since: since.Unix()})
	}

	for key, first := range t.seen {
		if !active[key] && now.Sub(first) > seenGrace {
			delete(t.seen, key)
		}
	}

	sort.Slice(games, func(i, j int) bool { return games[i].Name < games[j].Name })

	t.ticks = append(t.ticks, tick{ts: now, games: namesOf(games)})
	if len(t.ticks) > maxTicks {
		t.ticks = t.ticks[len(t.ticks)-maxTicks:]
	}
	return games, nil
}

// Current returns the display name of the most recently seen game, or "" if
// none is known to be running. It reads the last successful poll's result
// without taking a new snapshot, so it is cheap and safe to call on every
// UI render. The value can be up to one poll interval stale.
func (t *Tracker) Current() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.ticks) == 0 {
		return ""
	}
	last := t.ticks[len(t.ticks)-1]
	if len(last.games) == 0 {
		return ""
	}
	return last.games[0]
}

// During reports whether any game was running at any point inside [start,end].
// It returns the name of the first such game and true. The window is checked
// against recorded polls only: a gap in polling means an honest "unknown", not
// a false "nothing was running".
func (t *Tracker) During(start, end time.Time) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := len(t.ticks) - 1; i >= 0; i-- {
		tk := t.ticks[i]
		if tk.ts.Before(start) {
			break // ticks are time-ordered
		}
		if tk.ts.After(end) {
			continue
		}
		if len(tk.games) > 0 {
			return tk.games[0], true
		}
	}
	return "", false
}

func normExe(exe string) string {
	base := strings.ToLower(strings.TrimSpace(exe))
	if i := strings.LastIndex(base, "."); i >= 0 {
		base = base[:i]
	}
	return base
}

func namesOf(games []Game) []string {
	names := make([]string, 0, len(games))
	for _, g := range games {
		names = append(names, g.Name)
	}
	return names
}
