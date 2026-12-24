//go:build windows

package netinfo

import (
	"os/exec"
	"strings"
)

func DefaultGateway() string {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
		"(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "+
			"Sort-Object RouteMetric | Select-Object -First 1).NextHop")
	hideConsole(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	gw := strings.TrimSpace(string(out))
	if gw == "" || gw == "0.0.0.0" {
		return ""
	}
	return gw
}
