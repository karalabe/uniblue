// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package overrides

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/unifi"
)

// AliasesFromSnapshot indexes names, controller IDs, and IP addresses that
// identify a single hardware address in the current inventory. Names shared by
// multiple UniFi devices are kept separately in SharedDeviceNames so YAML rules
// keyed by a shared name still claim ownership over each matching device.
func AliasesFromSnapshot(snap *unifi.Snapshot) Aliases {
	if snap == nil {
		return Aliases{}
	}
	aliases := Aliases{DeviceByName: make(map[string]string), HostMACBySelector: make(map[string]string)}
	// Keep an empty entry after a collision so a third observation cannot
	// reinstate an ambiguous selector.
	add := func(index map[string]string, key, mac string) {
		if key == "" {
			return
		}
		if prev, seen := index[key]; seen && prev != mac {
			index[key] = ""
		} else {
			index[key] = mac
		}
	}
	addIP := func(raw, mac string) {
		if ip, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && ip.Zone() == "" {
			add(aliases.HostMACBySelector, ip.Unmap().String(), mac)
		}
	}
	carriers := make(map[string]map[string]bool)
	for _, dev := range snap.Devices {
		if mac, ok := config.ParseCanonicalMAC(dev.MAC); ok {
			name := strings.ToLower(strings.TrimSpace(dev.Name))
			add(aliases.DeviceByName, name, mac)
			if name != "" {
				if carriers[name] == nil {
					carriers[name] = make(map[string]bool)
				}
				carriers[name][mac] = true
			}
			add(aliases.HostMACBySelector, strings.TrimSpace(dev.ID), mac)
			addIP(dev.IP, mac)
		}
	}
	for _, cl := range snap.Clients {
		if mac, ok := config.ParseCanonicalMAC(cl.MAC); ok {
			add(aliases.HostMACBySelector, strings.TrimSpace(cl.ID), mac)
			addIP(cl.IP, mac)
			for _, ip := range cl.IPv6 {
				addIP(ip, mac)
			}
		}
	}
	for name, macs := range carriers {
		if len(macs) > 1 {
			if aliases.SharedDeviceNames == nil {
				aliases.SharedDeviceNames = make(map[string][]string)
			}
			aliases.SharedDeviceNames[name] = slices.Sorted(maps.Keys(macs))
		}
	}
	ambiguous := func(_, mac string) bool { return mac == "" }
	maps.DeleteFunc(aliases.DeviceByName, ambiguous)
	maps.DeleteFunc(aliases.HostMACBySelector, ambiguous)
	return aliases
}
