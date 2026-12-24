//go:build !windows

package netinfo

import "os/exec"

// hideConsole is a no-op off Windows, where child processes share the parent's
// terminal instead of allocating their own.
func hideConsole(cmd *exec.Cmd) {}
