//go:build !windows

package netinfo

import (
	"os/exec"
	"strings"
)

// DefaultGateway parses iproute2 or BSD route output for the default route.
func DefaultGateway() string {
	out, err := exec.Command("sh", "-c",
		"ip route show default 2>/dev/null || route -n get default 2>/dev/null").Output()
	if err != nil {
		return ""
	}
	fields := strings.Fields(string(out))
	for i, f := range fields {
		if (f == "via" || f == "gateway:") && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}
