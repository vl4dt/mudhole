package netinfo

import (
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// Vendor is what we can infer about a device from its hardware address.
type Vendor struct {
	Name string // display name
	Kind string // machine key used to pick vendor-specific instructions
}

var macRE = regexp.MustCompile(`([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}`)

// NeighborMAC returns the hardware address this host has learned for ip, or ""
// when the address is not on-link (which is normal for anything beyond the
// default gateway).
func NeighborMAC(ip string) string {
	if ip == "" {
		return ""
	}
	var out []byte
	var err error
	if runtime.GOOS == "windows" {
		c := exec.Command("arp", "-a", ip)
		hideConsole(c)
		out, err = c.Output()
	} else {
		out, err = exec.Command("sh", "-c",
			"ip neigh show "+ip+" 2>/dev/null || arp -n "+ip+" 2>/dev/null").Output()
	}
	if err != nil && len(out) == 0 {
		return ""
	}
	m := macRE.FindString(string(out))
	if m == "" {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(m, "-", ":"))
}

// oui maps the first three bytes of a hardware address to its vendor.
//
// This is deliberately a short list of prefixes that are well established,
// not a complete IEEE registry: a wrong vendor produces confidently wrong
// instructions, which is worse than admitting we do not know. Anything absent
// falls back to vendor-neutral advice that is still correct.
var oui = map[string]Vendor{
	// Ubiquiti — UniFi gateways, switches and access points.
	"24:5a:4c": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"78:45:58": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"74:ac:b9": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"04:18:d6": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"44:d9:e7": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"f0:9f:c2": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"68:d7:9a": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"70:a7:41": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"e0:63:da": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"b4:fb:e4": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"dc:9f:db": {Name: "Ubiquiti", Kind: "ubiquiti"},
	"9c:05:d6": {Name: "Ubiquiti", Kind: "ubiquiti"},

	// MikroTik — RouterOS, where SQM is a queue tree.
	"4c:5e:0c": {Name: "MikroTik", Kind: "mikrotik"},
	"6c:3b:6b": {Name: "MikroTik", Kind: "mikrotik"},
	"74:4d:28": {Name: "MikroTik", Kind: "mikrotik"},
	"cc:2d:e0": {Name: "MikroTik", Kind: "mikrotik"},
	"48:8f:5a": {Name: "MikroTik", Kind: "mikrotik"},
	"18:fd:74": {Name: "MikroTik", Kind: "mikrotik"},
	"dc:2c:6e": {Name: "MikroTik", Kind: "mikrotik"},
	"e4:8d:8c": {Name: "MikroTik", Kind: "mikrotik"},

	// AVM — FRITZ!Box, where the feature is called "Priorisierung".
	"38:2c:4a": {Name: "AVM FRITZ!Box", Kind: "fritzbox"},
	"9c:c7:a6": {Name: "AVM FRITZ!Box", Kind: "fritzbox"},
	"5c:49:79": {Name: "AVM FRITZ!Box", Kind: "fritzbox"},
	"c8:0e:14": {Name: "AVM FRITZ!Box", Kind: "fritzbox"},

	// Consumer routers: the instructions are generic, the name is a courtesy.
	"50:c7:bf": {Name: "TP-Link", Kind: "generic"},
	"a4:2b:b0": {Name: "TP-Link", Kind: "generic"},
	"98:da:c4": {Name: "TP-Link", Kind: "generic"},
	"04:d4:c4": {Name: "ASUS", Kind: "generic"},
	"1c:87:2c": {Name: "ASUS", Kind: "generic"},
	"2c:56:dc": {Name: "ASUS", Kind: "generic"},
	"00:14:6c": {Name: "Netgear", Kind: "generic"},
	"20:4e:7f": {Name: "Netgear", Kind: "generic"},
	"a0:40:a0": {Name: "Netgear", Kind: "generic"},
	"00:1b:11": {Name: "D-Link", Kind: "generic"},
	"1c:7e:e5": {Name: "D-Link", Kind: "generic"},
	"00:1d:cf": {Name: "ARRIS", Kind: "generic"},
	"3c:7a:8a": {Name: "ARRIS", Kind: "generic"},
	"00:1a:a1": {Name: "Cisco", Kind: "generic"},
	"00:1e:13": {Name: "Cisco", Kind: "generic"},
	"00:13:49": {Name: "Zyxel", Kind: "generic"},
	"5c:f4:ab": {Name: "Zyxel", Kind: "generic"},
	"00:11:32": {Name: "Synology", Kind: "generic"},
}

// VendorForMAC resolves a hardware address to a vendor, or an empty Vendor.
func VendorForMAC(mac string) Vendor {
	if len(mac) < 8 {
		return Vendor{}
	}
	key := strings.ToLower(mac[:8])
	if v, ok := oui[key]; ok {
		return v
	}
	return Vendor{}
}
