package netinfo

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// InterfaceWireless reports whether iface is a wireless interface.
//
// This matters for advice rather than measurement: a spike measured over
// Wi-Fi is a different kind of problem from the same spike on a cable, and
// telling someone to change a router setting when the air is at fault wastes
// their evening. When the answer is uncertain we return false and the advice
// stays neutral, which is wrong in a harmless direction.
func InterfaceWireless(iface string) bool {
	if iface == "" {
		return false
	}
	switch runtime.GOOS {
	case "linux":
		// The kernel exposes this symlink exactly for wireless devices.
		if _, err := os.Stat("/sys/class/net/" + iface + "/wireless"); err == nil {
			return true
		}
		_, err := os.Stat("/sys/class/net/" + iface + "/phy80211")
		return err == nil
	case "darwin":
		return darwinWireless(iface)
	default:
		return windowsWireless(iface)
	}
}

// darwinWireless maps a BSD device name such as en0 to its hardware port by
// reading the list networksetup already keeps.
func darwinWireless(iface string) bool {
	out, err := exec.Command("networksetup", "-listallhardwareports").Output()
	if err != nil {
		return false
	}
	var port string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Hardware Port:"):
			port = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		case strings.HasPrefix(line, "Device:"):
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if dev == iface {
				return strings.Contains(strings.ToLower(port), "wi-fi") ||
					strings.Contains(strings.ToLower(port), "airport")
			}
		}
	}
	return false
}

// windowsWireless compares the adapter name net.Interfaces reports against the
// names the WLAN service lists. Comparing names is enough because Windows
// keeps them unique per machine.
func windowsWireless(iface string) bool {
	c := exec.Command("netsh", "wlan", "show", "interfaces")
	hideConsole(c)
	out, err := c.Output()
	if err != nil {
		// netsh fails when the WLAN service is absent, which also means there
		// is no wireless adapter to be on.
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Name") {
			continue
		}
		if _, name, ok := strings.Cut(line, ":"); ok {
			if strings.TrimSpace(name) == iface {
				return true
			}
		}
	}
	return false
}
