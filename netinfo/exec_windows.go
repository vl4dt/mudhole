//go:build windows

package netinfo

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000 // CREATE_NO_WINDOW

// hideConsole makes a spawned console tool run without allocating a visible
// terminal. The desktop app is a GUI-subsystem binary, so every child that is
// itself a console app (arp, tracert, netsh, powershell) would otherwise get
// its own window that flashes on screen and vanishes when the command exits.
// Output capture is unaffected: it travels through pipes, not the console.
func hideConsole(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createNoWindow
}
