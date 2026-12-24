//go:build !windows

package gameproc

import "errors"

// listProcesses is unavailable off Windows: the process table there does not
// expose executable names to unprivileged readers in a portable way, and the
// feature is Windows-first because that is where competitive PC gaming lives.
// The tracker records no ticks, so episodes are simply unmarked rather than
// mis-marked.
func listProcesses() ([]string, error) {
	return nil, errors.New("game detection is only available on Windows")
}
