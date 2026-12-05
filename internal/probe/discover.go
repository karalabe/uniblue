// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"iter"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// mdnsMulticastAddr is the IPv4 RFC 6762 mDNS multicast group.
	mdnsMulticastAddr = "224.0.0.251:5353"

	// ssdpMulticastAddr is the IPv4 SSDP/UPnP multicast group.
	ssdpMulticastAddr = "239.255.255.250:1900"

	// wsDiscoveryAddr is the IPv4 WS-Discovery multicast group (ONVIF & WSD).
	wsDiscoveryAddr = "239.255.255.250:3702"

	// maxWSDPacketBytes bounds one WS-Discovery reply before XML parsing.
	maxWSDPacketBytes = 8192

	// discoveryWindow bounds the one-shot multicast collection window per scan.
	discoveryWindow = 1400 * time.Millisecond

	// mDNS anti-DoS memory caps bounding packet parsing, per-host/responder
	// cardinality, and global cache tables against spoofed multicast floods.
	maxDNSNameWireBytes             = 255
	maxDNSQuestionsPerPacket        = 64
	maxDNSRecordsPerPacket          = 128
	maxMDNSTXTEntriesPerRR          = 64
	maxMDNSTXTBytesPerInst          = 512
	maxMDNSServicesPerHost          = 64
	maxMDNSServicesPerResponder     = 512
	maxMDNSHostsPerResponder        = 512
	maxMDNSReflectedPerSenderTarget = 16 // per untrusted responder -> target IP admission threshold (multi-address instances admit if any target is below it)
	maxMDNSServicesTotal            = 4096
	maxMDNSHostsTotal               = 4096
	maxMDNSIPsPerHost               = 16
	maxMDNSRespondersPerAddress     = 8 // distinct responders tracked per (hostname, ip) address claim

	// SSDP limits bound advertisement storage and reserve space for gateway IGDs.
	maxSSDPHeaderLen        = 256
	maxSSDPLocationLen      = 512
	maxSSDPLocHitsPerIP     = 8
	maxSSDPIGDLocHitsPerIP  = 2 // caps IGD-labelled LOCATION URLs per responder IP
	maxSSDPLocHitsTotal     = 256
	maxSSDPIGDReservedSlots = 16 // gives InternetGatewayDevice hits eviction preference up to 16 entries (ordinary hits may fill the table when fewer IGDs exist)
	maxSSDPNoLocHitsPerIP   = 8
	maxSSDPNoLocHitsTotal   = 256
	maxSSDPSTsPerLocation   = 16
)

// mdnsQueryTypes lists high-signal DNS-SD service types queried in a single
// bounded browse pass so UniBlue discovers exact ports, models, and security
// posture across hundreds of smart-home, media, printer, and mobile ecosystems
// without blind port scanning.
var mdnsQueryTypes = []string{
	"_services._dns-sd._udp.local.",
	"_http._tcp.local.",
	"_https._tcp.local.",
	"_ipp._tcp.local.",
	"_ipps._tcp.local.",
	"_uscan._tcp.local.",
	"_uscans._tcp.local.",
	"_pdl-datastream._tcp.local.",
	"_esphomelib._tcp.local.",
	"_home-assistant._tcp.local.",
	"_googlecast._tcp.local.",
	"_airplay._tcp.local.",
	"_raop._tcp.local.",
	"_sonos._tcp.local.",
	"_hap._tcp.local.",
	"_hue._tcp.local.",
	"_wled._tcp.local.",
	"_hwenergy._tcp.local.",
	"_homewizard._tcp.local.",
	"_enphase-envoy._tcp.local.",
	"_octoprint._tcp.local.",
	"_axis-video._tcp.local.",
	"_dkapi._tcp.local.",
	"_soundtouch._tcp.local.",
	"_musc._tcp.local.",
	"_linkplay._tcp.local.",
	"_xbmc-jsonrpc-h._tcp.local.",
	"_plexmediasvr._tcp.local.",
	"_Volumio._tcp.local.",
	"_mpd._tcp.local.",
	"_afpovertcp._tcp.local.",
	"_adisk._tcp.local.",
	"_apple-mobdev2._tcp.local.",
	"_adb-tls-connect._tcp.local.",
	"_adb-tls-pairing._tcp.local.",
	"_zwave-js-server._tcp.local.",
	"_miio._udp.local.",
	"_lifx._udp.local.",
	"_coap._udp.local.",
	"_nanoleafapi._tcp.local.",
	"_homeconnect._tcp.local.",
	"_heos-audio._tcp.local.",
	"_viziocast._tcp.local.",
	"_philipstv_rpc._tcp.local.",
	"_philipstv_s_rpc._tcp.local.",
	"_androidtvremote2._tcp.local.",
	"_slzb-06._tcp.local.",
	"_smlight._tcp.local.",
	"_esphome-uart._tcp.local.",
	"_uzg-01._tcp.local.",
	"_zigbee-coordinator._tcp.local.",
	"_airgradient._tcp.local.",
	"_rfb._tcp.local.",
	"_smb._tcp.local.",
	// Additional smart-home, media, lighting, energy, and infrastructure DNS-SD types:
	"_matter._tcp.local.",
	"_matterc._udp.local.",
	"_meshcop._udp.local.",
	"_shelly._tcp.local.",
	"_openevse._tcp.local.",
	"_solaredge-modbus._tcp.local.",
	"_lutron._tcp.local.",
	"_powerview._tcp.local.",
	"_powerview-g3._tcp.local.",
	"_nut._tcp.local.",
	"_hap._udp.local.",
	"_homekit._tcp.local.",
	"_printer._tcp.local.",
	"_bond._tcp.local.",
	"_ecobee._tcp.local.",
	"_plugwise._tcp.local.",
	"_mypv._tcp.local.",
	"_nrgkick._tcp.local.",
	"_solarman._tcp.local.",
	"_mass._tcp.local.",
	"_wyoming._tcp.local.",
	"_kizbox._tcp.local.",
	"_deako._tcp.local.",
	"_elg._tcp.local.",
	"_bangolufsen._tcp.local.",
	"_devialet-http._tcp.local.",
	"_stream-magic._tcp.local.",
	"_technove-stations._tcp.local.",
}

// safeMDNSTXTKeys restricts persisted DNS-SD TXT attributes to benign model,
// protocol, and posture keys so room names, SSIDs, or tokens are never stored.
var safeMDNSTXTKeys = map[string]struct{}{
	"md": {}, "ty": {}, "pv": {}, "sf": {}, "rp": {}, "rs": {},
	"api_version": {}, "version": {}, "ver": {}, "fw": {}, "firmware": {},
	"model": {}, "product": {}, "board": {}, "platform": {}, "mac": {}, "macaddress": {},
	"api_encryption": {}, "network": {}, "gen": {}, "auth": {}, "auth_en": {},
	"usb_mfg": {}, "usb_mdl": {}, "printer-type": {}, "pdl": {}, "txtvers": {}, "am": {},
	// Matter, Thread (MeshCoP), IPP/IPPS, Shelly, and NUT allowlisted metadata keys:
	"d": {}, "vp": {}, "cm": {}, "dt": {}, "ph": {}, "pi": {}, "sii": {}, "sai": {}, "t": {},
	"tv": {}, "sb": {}, "at": {}, "pt": {}, "sq": {}, "vn": {}, "mn": {}, "id": {},
	"app": {}, "qtotal": {}, "adminurl": {}, "urf": {}, "color": {}, "duplex": {}, "tls": {},
}

// MDNSService records a single DNS-SD service advertisement observed on the LAN
// along with observer, address-family, target, freshness, and reflection provenance.
type MDNSService struct {
	// Type is the normalized DNS-SD service type (e.g., "_esphomelib._tcp").
	Type string `json:"type"`

	// Instance is the advertised instance label (e.g., "living-room-sensor").
	Instance string `json:"instance,omitempty"`

	// Port is the SRV target port advertised by the service.
	Port int `json:"port,omitempty"`

	// Transport is the real L4 transport ("tcp" or "udp"). Note: Matter operational
	// (_matter._tcp) uses UDP despite its DNS-SD _tcp label.
	Transport string `json:"transport,omitempty"`

	// TargetHost is the SRV target hostname (e.g., "printer.local").
	TargetHost string `json:"target_host,omitempty"`

	// TargetIPs lists resolved IPv4 and/or IPv6 addresses for TargetHost.
	TargetIPs []string `json:"target_ips,omitempty"`

	// ResponderIP is the source IP that sent the multicast/unicast mDNS packet.
	ResponderIP string `json:"responder_ip,omitempty"`

	// Reflected is true when ResponderIP differs from the resolved target host IP,
	// indicating an mDNS proxy/reflector forwarded the advertisement across VLANs.
	Reflected bool `json:"reflected,omitempty"`

	// TrustedReflector is true when Reflected is set and ResponderIP matches a
	// configured local gateway mDNS reflector.
	TrustedReflector bool `json:"trusted_reflector,omitempty"`

	// AddressFamily records "ipv4", "ipv6", or "dual".
	AddressFamily string `json:"address_family,omitempty"`

	// ObserverInterface names the local interface where the record was received.
	ObserverInterface string `json:"observer_interface,omitempty"`

	// ObserverVLAN names the VLAN or zone of the observing interface.
	ObserverVLAN string `json:"observer_vlan,omitempty"`

	// ObservedAt records receipt of the SRV, or the PTR for a browse-only instance.
	ObservedAt *time.Time `json:"observed_at,omitempty"`

	// TTLSeconds is the TTL of the record identified by ObservedAt.
	TTLSeconds uint32 `json:"ttl_seconds,omitempty"`

	// ExpiresAt records when this cached advertisement expires.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	// Withdrawn is true when an RFC 6762 TTL=0 goodbye packet revoked this service.
	Withdrawn bool `json:"withdrawn,omitempty"`

	// TXT holds allowlisted key=value metadata pairs (e.g., "sf=1", "api_encryption=Noise_NNpsk0").
	TXT []string `json:"txt,omitempty"`

	// validUntil bounds reuse of the service's PTR, SRV, and displayed TXT evidence.
	validUntil time.Time

	// targetExpiries holds address claims that expire before the service evidence.
	targetExpiries map[string]time.Time
}

// UPnPDevice records SSDP advertisements. Saved profiles may also contain
// metadata from a UPnP device description.
type UPnPDevice struct {
	// ST is the SSDP Search Target / Notification Type URN.
	ST string `json:"st,omitempty"`

	// Server is the SSDP SERVER header (e.g., "Linux/4.14 UPnP/1.0 MiniUPnPd/2.3").
	Server string `json:"server,omitempty"`

	// Port is the advertised TCP port of a same-host HTTP(S) LOCATION.
	Port int `json:"port,omitempty"`

	// DeviceType is the XML <deviceType> URN.
	DeviceType string `json:"device_type,omitempty"`

	// Manufacturer is the XML <manufacturer> string.
	Manufacturer string `json:"manufacturer,omitempty"`

	// ModelName is the XML <modelName> string.
	ModelName string `json:"model_name,omitempty"`

	// ModelNumber is the XML <modelNumber> string.
	ModelNumber string `json:"model_number,omitempty"`

	// ServiceTypes lists UPnP service URNs advertised by the device.
	ServiceTypes []string `json:"service_types,omitempty"`

	// ObserverInterface names the local interface where this SSDP advertisement was received.
	ObserverInterface string `json:"observer_interface,omitempty"`

	// ObserverVLAN names the VLAN or zone of the observing interface.
	ObserverVLAN string `json:"observer_vlan,omitempty"`

	// AddressFamily records "ipv4" or "ipv6" for the responding device address.
	AddressFamily string `json:"address_family,omitempty"`

	// ObservedAt is optional observation metadata recording when this SSDP
	// advertisement was last received (not populated by the built-in SSDP collector).
	ObservedAt *time.Time `json:"observed_at,omitempty"`

	// ExpiresAt is optional observation metadata recording when this cached SSDP
	// advertisement expires (not tracked by the built-in SSDP collector).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	// Withdrawn is optional observation metadata indicating an SSDP ssdp:byebye
	// revocation (not processed by the built-in SSDP collector).
	Withdrawn bool `json:"withdrawn,omitempty"`
}

// WSDiscoveryRecord stores one WS-Discovery ProbeMatch (ONVIF cameras, WSD printers/hosts).
type WSDiscoveryRecord struct {
	// Types lists resolved local-name device types (e.g., "NetworkVideoTransmitter").
	Types []string `json:"types,omitempty"`

	// Scopes lists allowlisted non-sensitive scope tokens (e.g., "onvif://www.onvif.org/type/video_encoder").
	Scopes []string `json:"scopes,omitempty"`

	// Ports lists TCP ports parsed from same-host XAddr HTTP(S) URLs.
	Ports []int `json:"ports,omitempty"`

	// ObserverInterface names the local interface where this ProbeMatch was received.
	ObserverInterface string `json:"observer_interface,omitempty"`

	// ObserverVLAN names the VLAN or zone of the observing interface.
	ObserverVLAN string `json:"observer_vlan,omitempty"`

	// AddressFamily records "ipv4" or "ipv6" for the responding device address.
	AddressFamily string `json:"address_family,omitempty"`

	// ObservedAt is optional observation metadata recording when this ProbeMatch
	// was last received (left unset by the built-in WS-Discovery collector).
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

// LANDiscovery holds all passive/multicast observations indexed by IPv4/IPv6 address.
type LANDiscovery struct {
	// MDNS maps each discovered IP address to its observed DNS-SD service records.
	MDNS map[string][]MDNSService

	// UPnP maps each discovered IP address to its SSDP/UPnP device summaries.
	UPnP map[string][]UPnPDevice

	// WSDiscovery maps each discovered IP address to its WS-Discovery ProbeMatch records.
	WSDiscovery map[string][]WSDiscoveryRecord

	// PortsByIP maps each discovered IP address to deduplicated, sorted TCP port hints.
	PortsByIP map[string][]int

	// RawPrintIPs maps each IP address to its set of zero-byte sink ports
	// (both raw printer data-stream ports and raw serial/Zigbee UART bridge ports).
	RawPrintIPs map[string]map[int]struct{}

	// Unavailable maps an observer VLAN or discovery family label to the reason
	// discovery could not run there.
	Unavailable map[string]string

	// nextExpiry is the earliest dependency that can change the materialized mDNS view.
	nextExpiry time.Time
}

// at returns the still-supported observations without mutating the shared sweep.
// Its safety guards remain in force even when the corresponding positive evidence expires.
func (d *LANDiscovery) at(now time.Time) *LANDiscovery {
	if d == nil || d.nextExpiry.IsZero() || now.Before(d.nextExpiry) {
		return d
	}
	view := *d
	view.MDNS = make(map[string][]MDNSService, len(d.MDNS))
	for ip, services := range d.MDNS {
		for _, svc := range services {
			if !svc.validUntil.IsZero() && !now.Before(svc.validUntil) {
				continue
			}
			if len(svc.targetExpiries) > 0 {
				expired := func(target string) bool {
					until, ok := svc.targetExpiries[target]
					return ok && !now.Before(until)
				}
				if expired(ip) {
					continue
				}
				svc.TargetIPs = slices.DeleteFunc(slices.Clone(svc.TargetIPs), expired)
				svc.AddressFamily = IPFamily(svc.TargetIPs)
			}
			view.MDNS[ip] = append(view.MDNS[ip], svc)
		}
	}
	view.collectPortHints()
	return &view
}

// collectPortHints collects TCP hints and the earliest expiry among the admitted services.
func (d *LANDiscovery) collectPortHints() {
	d.nextExpiry = time.Time{}
	noteExpiry := func(until time.Time) {
		if !until.IsZero() && (d.nextExpiry.IsZero() || until.Before(d.nextExpiry)) {
			d.nextExpiry = until
		}
	}
	ports := make(map[string][]int)
	add := func(ip string, port int) {
		if ip != "" && port > 0 && port <= 65535 && !isRawPrintSinkPort(port, d, ip) {
			ports[ip] = append(ports[ip], port)
		}
	}
	for ip, list := range d.MDNS {
		for _, svc := range list {
			noteExpiry(svc.validUntil)
			if len(svc.targetExpiries) > 0 {
				for _, target := range svc.TargetIPs {
					noteExpiry(svc.targetExpiries[target])
				}
			}
			if svc.Transport == "tcp" && !svc.Reflected && !isMDNSZeroByteSink(svc.Type) {
				add(ip, svc.Port)
			}
		}
	}
	for ip, list := range d.WSDiscovery {
		for _, rec := range list {
			for _, p := range rec.Ports {
				add(ip, p)
			}
		}
	}
	for ip, list := range ports {
		sort.Ints(list)
		ports[ip] = slices.Compact(list)
	}
	d.PortsByIP = ports
}

// senderBuckets tracks per-sender entry counts with O(1) amortized updates and
// O(1) lookup of the heaviest sender so cache eviction never performs full-table
// scans under spoofed multi-source floods.
type senderBuckets struct {
	counts   map[string]int
	byCount  map[int]map[string]struct{}
	maxCount int
}

func newSenderBuckets() *senderBuckets {
	return &senderBuckets{
		counts:  make(map[string]int),
		byCount: make(map[int]map[string]struct{}),
	}
}

func (b *senderBuckets) inc(sender string) {
	if sender == "" {
		return
	}
	old := b.counts[sender]
	if old > 0 {
		if set := b.byCount[old]; set != nil {
			delete(set, sender)
			if len(set) == 0 {
				delete(b.byCount, old)
			}
		}
	}
	next := old + 1
	b.counts[sender] = next
	if b.byCount[next] == nil {
		b.byCount[next] = make(map[string]struct{})
	}
	b.byCount[next][sender] = struct{}{}
	if next > b.maxCount {
		b.maxCount = next
	}
}

func (b *senderBuckets) dec(sender string) {
	if sender == "" {
		return
	}
	old := b.counts[sender]
	if old <= 0 {
		return
	}
	if set := b.byCount[old]; set != nil {
		delete(set, sender)
		if len(set) == 0 {
			delete(b.byCount, old)
		}
	}
	next := old - 1
	if next > 0 {
		b.counts[sender] = next
		if b.byCount[next] == nil {
			b.byCount[next] = make(map[string]struct{})
		}
		b.byCount[next][sender] = struct{}{}
	} else {
		delete(b.counts, sender)
	}
	for b.maxCount > 0 && len(b.byCount[b.maxCount]) == 0 {
		b.maxCount--
	}
}

func (b *senderBuckets) heaviest() (string, int) {
	for b.maxCount > 0 && len(b.byCount[b.maxCount]) == 0 {
		b.maxCount--
	}
	if b.maxCount == 0 {
		return "", 0
	}
	for s := range b.byCount[b.maxCount] {
		return s, b.maxCount
	}
	return "", 0
}

// DiscoveryCache retains durable, TTL-bounded passive discovery observations
// across full-scan and live recomputations, supporting IPv4/IPv6 AAAA records,
// RFC 6762 TTL=0 goodbye withdrawal, and reflection tracking.
type DiscoveryCache struct {
	mu                sync.RWMutex
	trustedReflectors map[string]struct{}

	// mDNS service instance table and secondary anti-DoS accounting indexes
	// (per-responder/unresolved/per-target counts, O(1) heaviest-sender buckets,
	// and reflected non-sink vs. zero-byte sink key sets kept in lockstep by
	// ensureMDNSInstLocked, indexReflectedInstLocked, unindexReflectedInstLocked,
	// and deleteMDNSInstLocked).
	mdnsInst            map[string]*cachedMDNSInst
	respInstCount       map[string]int
	respUnresolvedCount map[string]int
	targetInstCount     map[string]int
	allInstBuckets      *senderBuckets
	reflInstBuckets     *senderBuckets
	respInstKeys        map[string]map[string]struct{}
	respReflNonSinkKeys map[string]map[string]struct{}
	respReflSinkKeys    map[string]map[string]struct{}
	targetReflKeys      map[string]map[string]struct{}
	respTargetInstCount map[string]map[string]int

	// mDNS hostname A/AAAA table and matching anti-DoS accounting indexes
	// maintained by recordHostIPLocked, removeHostIPSourceLocked, and deleteHostLocked.
	hostIPs          map[string]map[string]cachedHostIP // hostname -> ip -> responder expirations
	hostOwner        map[string]string                  // hostname -> first responderIP that created it
	hostReflected    map[string]bool                    // hostname -> currently indexed as reflected
	respHostCount    map[string]int
	ipHostCount      map[string]int
	allHostBuckets   *senderBuckets
	reflHostBuckets  *senderBuckets
	respHostKeys     map[string]map[string]struct{}
	respReflHostKeys map[string]map[string]struct{}
	ipReflHosts      map[string]map[string]struct{}
	respIPHostCount  map[string]map[string]int

	upnp    map[string][]UPnPDevice
	wsd     map[string][]WSDiscoveryRecord
	unavail map[string]string
}

// cachedHostIP maps each responder IP that advertised a given (hostname, ip)
// A/AAAA record to that claim's expiration timestamp so sources expire independently.
type cachedHostIP map[string]time.Time

// supportedUntil returns the later of the responder's claim and the target's
// own claim. A different responder cannot extend the address binding.
func (sources cachedHostIP) supportedUntil(ip, responder string) time.Time {
	until := sources[responder]
	if self := sources[ip]; self.After(until) {
		return self
	}
	return until
}

// mdnsLifetime tracks one resource record independently of its siblings.
type mdnsLifetime struct {
	observed time.Time
	ttl      uint32
}

// expires reports the end of the record's validity window.
func (r mdnsLifetime) expires() time.Time {
	return r.observed.Add(time.Duration(r.ttl) * time.Second)
}

// live reports whether the record is present, positive, and unexpired.
func (r mdnsLifetime) live(now time.Time) bool {
	return r.ttl > 0 && now.Before(r.expires())
}

// cachedMDNSInst wraps a cached MDNSService with the exact accounting state
// recorded at insertion so promotion or deletion reverses every index cleanly.
type cachedMDNSInst struct {
	svc               MDNSService
	ptr, srv, txt     mdnsLifetime
	srvPriorityWeight uint32
	txtDigest         [sha256.Size]byte
	createdBy         string   // responderIP charged in per-responder counts and buckets
	reflectedIndexed  bool     // whether currently indexed in reflInstBuckets and reflected key sets
	reflectedSink     bool     // whether indexed under respReflSinkKeys instead of respReflNonSinkKeys
	countedTargetIPs  []string // target IPs charged in targetInstCount and targetReflKeys
	countedUnresolved bool     // whether charged in respUnresolvedCount (no resolved target IP at insert)
}

// NewDiscoveryCache initializes an empty durable DiscoveryCache.
func NewDiscoveryCache() *DiscoveryCache {
	return &DiscoveryCache{
		mdnsInst:            make(map[string]*cachedMDNSInst),
		respInstCount:       make(map[string]int),
		respUnresolvedCount: make(map[string]int),
		targetInstCount:     make(map[string]int),
		allInstBuckets:      newSenderBuckets(),
		reflInstBuckets:     newSenderBuckets(),
		respInstKeys:        make(map[string]map[string]struct{}),
		respReflNonSinkKeys: make(map[string]map[string]struct{}),
		respReflSinkKeys:    make(map[string]map[string]struct{}),
		targetReflKeys:      make(map[string]map[string]struct{}),
		respTargetInstCount: make(map[string]map[string]int),
		hostIPs:             make(map[string]map[string]cachedHostIP),
		hostOwner:           make(map[string]string),
		hostReflected:       make(map[string]bool),
		respHostCount:       make(map[string]int),
		ipHostCount:         make(map[string]int),
		allHostBuckets:      newSenderBuckets(),
		reflHostBuckets:     newSenderBuckets(),
		respHostKeys:        make(map[string]map[string]struct{}),
		respReflHostKeys:    make(map[string]map[string]struct{}),
		ipReflHosts:         make(map[string]map[string]struct{}),
		respIPHostCount:     make(map[string]map[string]int),
		upnp:                make(map[string][]UPnPDevice),
		wsd:                 make(map[string][]WSDiscoveryRecord),
		unavail:             make(map[string]string),
	}
}

// SetTrustedReflectors configures local gateway/router IP addresses that are
// authorized to reflect cross-VLAN mDNS advertisements.
func (c *DiscoveryCache) SetTrustedReflectors(ips []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ips) == 0 {
		c.trustedReflectors = nil
		return
	}
	set := make(map[string]struct{}, len(ips))
	for _, raw := range ips {
		if norm := canonicalIPKey(raw); norm != "" {
			set[norm] = struct{}{}
		}
	}
	c.trustedReflectors = set
}

func (c *DiscoveryCache) isTrustedReflectorLocked(ip string) bool {
	if ip == "" || len(c.trustedReflectors) == 0 {
		return false
	}
	_, ok := c.trustedReflectors[ip]
	return ok
}

// MarkUnavailable records that passive discovery could not run on observerVLAN
// (e.g., missing interface attachment or permission error) so callers preserve
// explicit visibility gaps instead of treating silence as absence.
func (c *DiscoveryCache) MarkUnavailable(observerVLAN, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unavail[observerVLAN] = reason
}

// IngestMDNSPacket decodes one raw mDNS/DNS-SD UDP datagram with full PTR, SRV,
// TXT, A, and AAAA assembly, TTL expiry tracking, RFC 6762 goodbye withdrawal
// (TTL == 0), and mDNS reflector detection.
func (c *DiscoveryCache) IngestMDNSPacket(pkt []byte, responderIP, observerIface, observerVLAN string, now time.Time) {
	recs := parseDNSPacket(pkt)
	if len(recs) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normResp := canonicalIPKey(responderIP)
	if normResp == "" {
		return
	}

	// Pre-scan packet SRV and A/AAAA hints so per-target-IP caps can be applied
	// accurately even when PTR/SRV records precede A/AAAA in the datagram.
	pktHostIPs := make(map[string][]string)
	pktInstHost := make(map[string]string)
	for _, rr := range recs {
		switch rr.rrType {
		case 1:
			if rr.ipv4 != "" && rr.ttl > 0 {
				h := strings.ToLower(rr.name)
				pktHostIPs[h] = appendUniqueString(pktHostIPs[h], canonicalIPKey(rr.ipv4))
			}
		case 28:
			if rr.ipv6 != "" && rr.ttl > 0 {
				h := strings.ToLower(rr.name)
				pktHostIPs[h] = appendUniqueString(pktHostIPs[h], canonicalIPKey(rr.ipv6))
			}
		case 33:
			if rr.target != "" {
				pktInstHost[strings.ToLower(rr.name)] = strings.ToLower(rr.target)
			}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Pass 1: ingest A and AAAA address records first so target IPs are known
	// when service instances are created below.
	for _, rr := range recs {
		switch rr.rrType {
		case 1: // A (IPv4)
			if rr.ipv4 != "" {
				c.recordHostIPLocked(strings.ToLower(rr.name), canonicalIPKey(rr.ipv4), normResp, rr.ttl, now)
			}
		case 28: // AAAA (IPv6)
			if rr.ipv6 != "" {
				c.recordHostIPLocked(strings.ToLower(rr.name), canonicalIPKey(rr.ipv6), normResp, rr.ttl, now)
			}
		}
	}

	resolveTargetIPs := func(fullInstName, explicitTargetHost string) []string {
		th := explicitTargetHost
		if th == "" {
			th = pktInstHost[strings.ToLower(fullInstName)]
		}
		if th == "" {
			return nil
		}
		var out []string
		for ip, entry := range c.hostIPs[th] {
			if !now.Before(entry.supportedUntil(ip, normResp)) {
				continue
			}
			out = appendUniqueString(out, ip)
		}
		for _, ip := range pktHostIPs[th] {
			out = appendUniqueString(out, ip)
		}
		sort.Strings(out)
		return out
	}

	// Assemble records independently for each responder. Snapshot selects the
	// best complete observation for each target without combining TXT or TTLs.
	instanceKey := func(fullName string) string {
		return strings.ToLower(observerVLAN + "|" + fullName + "|" + normResp)
	}
	for _, rr := range recs {
		life := mdnsLifetime{observed: now.UTC(), ttl: rr.ttl}
		switch rr.rrType {
		case 12: // PTR
			svcType := normalizeMDNSType(rr.name)
			if svcType == "" || strings.HasPrefix(strings.ToLower(svcType), "_services.") {
				continue
			}
			// Ignore PTR records whose target instance name embeds a different
			// DNS-SD service type (or omits a valid service type), blocking
			// PTR type-confusion spoofing across unrelated services.
			targetType := extractMDNSTypeFromFull(rr.target)
			if targetType == "" || !strings.EqualFold(targetType, svcType) {
				continue
			}
			key := instanceKey(rr.target)
			targetIPs := resolveTargetIPs(rr.target, "")
			inst := c.ensureMDNSInstLocked(key, svcType, extractMDNSInstance(rr.target, svcType), normResp, observerIface, observerVLAN, targetIPs, rr.ttl)
			if inst == nil {
				continue
			}
			inst.ptr = life
		case 33: // SRV
			svcType := extractMDNSTypeFromFull(rr.name)
			if svcType == "" {
				continue
			}
			key := instanceKey(rr.name)
			targetHost := strings.ToLower(rr.target)
			targetIPs := resolveTargetIPs(rr.name, targetHost)
			inst := c.ensureMDNSInstLocked(key, svcType, extractMDNSInstance(rr.name, svcType), normResp, observerIface, observerVLAN, targetIPs, rr.ttl)
			if inst == nil {
				continue
			}
			if rr.ttl == 0 && (inst.svc.TargetHost != targetHost || inst.svc.Port != rr.port || inst.srvPriorityWeight != rr.srvPriorityWeight) {
				continue // a goodbye for another endpoint does not revoke this one
			}
			inst.srv = life
			inst.srvPriorityWeight = rr.srvPriorityWeight
			inst.svc.Port = rr.port
			inst.svc.TargetHost = targetHost
			if rr.ttl > 0 && containsString(targetIPs, normResp) {
				c.unindexReflectedInstLocked(key, inst)
			}
		case 16: // TXT
			svcType := extractMDNSTypeFromFull(rr.name)
			if svcType == "" {
				continue
			}
			key := instanceKey(rr.name)
			targetIPs := resolveTargetIPs(rr.name, "")
			inst := c.ensureMDNSInstLocked(key, svcType, extractMDNSInstance(rr.name, svcType), normResp, observerIface, observerVLAN, targetIPs, rr.ttl)
			if inst == nil {
				continue
			}
			if rr.ttl == 0 && inst.txtDigest != rr.txtDigest {
				continue
			}
			inst.txt = life
			inst.txtDigest = rr.txtDigest
			inst.svc.TXT = nil
			if rr.ttl > 0 {
				inst.svc.TXT = filterMDNSTXT(rr.txt)
			}
		}
	}
}

func appendUniqueString(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, cur := range list {
		if cur == v {
			return list
		}
	}
	return append(list, v)
}

func decCountMap(m map[string]int, key string) {
	if key == "" {
		return
	}
	if m[key] > 1 {
		m[key]--
	} else {
		delete(m, key)
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func addNestedSet(m map[string]map[string]struct{}, outer, inner string) {
	if outer == "" || inner == "" {
		return
	}
	if m[outer] == nil {
		m[outer] = make(map[string]struct{})
	}
	m[outer][inner] = struct{}{}
}

func delNestedSet(m map[string]map[string]struct{}, outer, inner string) {
	if set := m[outer]; set != nil {
		delete(set, inner)
		if len(set) == 0 {
			delete(m, outer)
		}
	}
}

func incNestedCount(m map[string]map[string]int, outer, inner string) {
	if outer == "" || inner == "" {
		return
	}
	if m[outer] == nil {
		m[outer] = make(map[string]int)
	}
	m[outer][inner]++
}

func decNestedCount(m map[string]map[string]int, outer, inner string) {
	if innerMap := m[outer]; innerMap != nil {
		if innerMap[inner] > 1 {
			innerMap[inner]--
		} else {
			delete(innerMap, inner)
			if len(innerMap) == 0 {
				delete(m, outer)
			}
		}
	}
}

func pickAnyKey(set map[string]struct{}) string {
	for k := range set {
		return k
	}
	return ""
}

// indexReflectedInstLocked registers a non-authoritative service instance in
// the reflected eviction buckets and per-target sets, separating zero-byte
// sinks from regular services so sink guards survive churn.
func (c *DiscoveryCache) indexReflectedInstLocked(k string, inst *cachedMDNSInst) {
	if inst.reflectedIndexed {
		return
	}
	inst.reflectedIndexed = true
	inst.reflectedSink = isMDNSZeroByteSink(inst.svc.Type)
	if inst.createdBy != "" {
		c.reflInstBuckets.inc(inst.createdBy)
		if inst.reflectedSink {
			addNestedSet(c.respReflSinkKeys, inst.createdBy, k)
		} else {
			addNestedSet(c.respReflNonSinkKeys, inst.createdBy, k)
		}
	}
	for _, tip := range inst.countedTargetIPs {
		addNestedSet(c.targetReflKeys, tip, k)
		incNestedCount(c.respTargetInstCount, inst.createdBy, tip)
	}
}

// unindexReflectedInstLocked removes an instance from the reflected eviction
// indexes, called both on deletion and when a matching SRV confirms authority.
func (c *DiscoveryCache) unindexReflectedInstLocked(k string, inst *cachedMDNSInst) {
	if !inst.reflectedIndexed {
		return
	}
	inst.reflectedIndexed = false
	if inst.createdBy != "" {
		c.reflInstBuckets.dec(inst.createdBy)
		if inst.reflectedSink {
			delNestedSet(c.respReflSinkKeys, inst.createdBy, k)
		} else {
			delNestedSet(c.respReflNonSinkKeys, inst.createdBy, k)
		}
	}
	for _, tip := range inst.countedTargetIPs {
		delNestedSet(c.targetReflKeys, tip, k)
		decNestedCount(c.respTargetInstCount, inst.createdBy, tip)
	}
}

// deleteHostLocked removes host and every IP claim beneath it while decrementing
// all per-IP, per-responder, and reflected host accounting structures.
func (c *DiscoveryCache) deleteHostLocked(host string) {
	ipMap, ok := c.hostIPs[host]
	if !ok {
		return
	}
	owner := c.hostOwner[host]
	for ip, entry := range ipMap {
		decCountMap(c.ipHostCount, ip)
		if _, auth := entry[ip]; !auth {
			delNestedSet(c.ipReflHosts, ip, host)
			decNestedCount(c.respIPHostCount, owner, ip)
		}
	}
	delete(c.hostIPs, host)
	if c.hostReflected[host] {
		delete(c.hostReflected, host)
		if owner != "" {
			c.reflHostBuckets.dec(owner)
			delNestedSet(c.respReflHostKeys, owner, host)
		}
	}
	if owner != "" {
		delete(c.hostOwner, host)
		decCountMap(c.respHostCount, owner)
		c.allHostBuckets.dec(owner)
		delNestedSet(c.respHostKeys, owner, host)
	}
}

// deleteMDNSInstLocked removes cached instance k and reverses all responder,
// reflected, unresolved, and per-target counts recorded for it.
func (c *DiscoveryCache) deleteMDNSInstLocked(k string) {
	inst, ok := c.mdnsInst[k]
	if !ok {
		return
	}
	c.unindexReflectedInstLocked(k, inst)
	delete(c.mdnsInst, k)
	if inst.createdBy != "" {
		decCountMap(c.respInstCount, inst.createdBy)
		c.allInstBuckets.dec(inst.createdBy)
		delNestedSet(c.respInstKeys, inst.createdBy, k)
	}
	if inst.countedUnresolved {
		decCountMap(c.respUnresolvedCount, inst.createdBy)
	}
	for _, tip := range inst.countedTargetIPs {
		decCountMap(c.targetInstCount, tip)
	}
}

// evictReflectedHostForIPLocked frees one per-IP host slot on ip by evicting a
// reflected claim from the heaviest sender using max-min fairness, while
// protecting trusted reflectors from displacement by non-authoritative senders.
func (c *DiscoveryCache) evictReflectedHostForIPLocked(ip, incomingResp string, incomingIsAuth, incomingIsTrusted bool) bool {
	candidates := c.ipReflHosts[ip]
	if len(candidates) == 0 {
		return false
	}
	incomingPerIP := 0
	if incomingResp != "" {
		incomingPerIP = c.respIPHostCount[incomingResp][ip]
	}
	bestHost := ""
	bestPerIP := -1
	bestGlobal := -1
	for h := range candidates {
		owner := c.hostOwner[h]
		if !incomingIsAuth && c.isTrustedReflectorLocked(owner) {
			continue
		}
		perIP := c.respIPHostCount[owner][ip]
		glob := c.respHostCount[owner]
		if bestHost == "" || perIP > bestPerIP || (perIP == bestPerIP && glob > bestGlobal) {
			bestHost = h
			bestPerIP = perIP
			bestGlobal = glob
		}
	}
	if bestHost == "" {
		return false
	}
	if !incomingIsAuth && !incomingIsTrusted {
		if !(bestPerIP > incomingPerIP+1 || (incomingPerIP == 0 && bestPerIP >= 1)) {
			return false
		}
	}
	owner := c.hostOwner[bestHost]
	delete(c.hostIPs[bestHost], ip)
	decCountMap(c.ipHostCount, ip)
	delNestedSet(c.ipReflHosts, ip, bestHost)
	decNestedCount(c.respIPHostCount, owner, ip)
	if len(c.hostIPs[bestHost]) == 0 {
		c.deleteHostLocked(bestHost)
	}
	return true
}

// evictGlobalHostLocked frees one global hostname slot in O(1) by first
// evicting from the heaviest reflected sender and then applying max-min
// fairness across all senders.
func (c *DiscoveryCache) evictGlobalHostLocked(incomingResp string, incomingIsAuth, incomingIsTrusted bool) bool {
	// Pass 1 (O(1)): evict from the heaviest reflected/third-party sender.
	if sender, cnt := c.reflHostBuckets.heaviest(); sender != "" && cnt > 0 {
		if cnt > 1 || incomingIsAuth || incomingIsTrusted {
			if h := pickAnyKey(c.respReflHostKeys[sender]); h != "" {
				c.deleteHostLocked(h)
				return true
			}
		}
	}
	// Pass 2 (O(1)): max-min fairness across all senders.
	incomingCount := c.respHostCount[incomingResp]
	sender, maxCount := c.allHostBuckets.heaviest()
	if sender == "" || !(maxCount > incomingCount+1 || (incomingCount == 0 && maxCount > 1)) {
		return false
	}
	if h := pickAnyKey(c.respHostKeys[sender]); h != "" {
		c.deleteHostLocked(h)
		return true
	}
	return false
}

// evictReflectedInstForTargetLocked frees one per-target service slot on
// targetIP by evicting a reflected entry from the heaviest sender, preferring
// non-sink entries so zero-byte sinks survive churn and protecting trusted
// reflectors from non-authoritative senders.
func (c *DiscoveryCache) evictReflectedInstForTargetLocked(targetIP, incomingResp string, incomingIsAuth, incomingIsTrusted, incomingIsSink bool) bool {
	candidates := c.targetReflKeys[targetIP]
	if len(candidates) == 0 {
		return false
	}
	incomingPerTarget := 0
	if incomingResp != "" {
		incomingPerTarget = c.respTargetInstCount[incomingResp][targetIP]
	}
	bestKey := ""
	bestSink := true
	bestPerTarget := -1
	bestGlobal := -1
	for k := range candidates {
		inst := c.mdnsInst[k]
		if inst == nil {
			continue
		}
		if !incomingIsAuth && c.isTrustedReflectorLocked(inst.createdBy) {
			continue
		}
		sink := isMDNSZeroByteSink(inst.svc.Type)
		perTarget := c.respTargetInstCount[inst.createdBy][targetIP]
		glob := c.respInstCount[inst.createdBy]
		if bestKey == "" ||
			(bestSink && !sink) ||
			(sink == bestSink && (perTarget > bestPerTarget || (perTarget == bestPerTarget && glob > bestGlobal))) {
			bestKey = k
			bestSink = sink
			bestPerTarget = perTarget
			bestGlobal = glob
		}
	}
	if bestKey == "" {
		return false
	}
	if !incomingIsAuth && !incomingIsTrusted {
		sinkReplacesNonSink := incomingIsSink && !bestSink
		fair := bestPerTarget > incomingPerTarget+1 || (incomingPerTarget == 0 && bestPerTarget >= 1)
		if !sinkReplacesNonSink && !fair {
			return false
		}
	}
	c.deleteMDNSInstLocked(bestKey)
	return true
}

// evictGlobalMDNSInstLocked frees one global service slot in O(1), evicting
// non-sink reflected entries from the heaviest third-party sender first so
// zero-byte sink guards survive floods, then falling back to max-min fairness.
func (c *DiscoveryCache) evictGlobalMDNSInstLocked(incomingResp string, incomingIsAuth, incomingIsTrusted bool) bool {
	// Pass 1 (O(1)): evict from the heaviest reflected/third-party sender,
	// preferring non-sink entries so zero-byte sink guards survive churn.
	if sender, cnt := c.reflInstBuckets.heaviest(); sender != "" && cnt > 0 {
		if cnt > 1 || incomingIsAuth || incomingIsTrusted {
			k := pickAnyKey(c.respReflNonSinkKeys[sender])
			if k == "" {
				k = pickAnyKey(c.respReflSinkKeys[sender])
			}
			if k != "" {
				c.deleteMDNSInstLocked(k)
				return true
			}
		}
	}
	// Pass 2 (O(1)): max-min fairness across all senders when no reflected entries remain.
	incomingCount := c.respInstCount[incomingResp]
	sender, maxCount := c.allInstBuckets.heaviest()
	if sender == "" || !(maxCount > incomingCount+1 || (incomingCount == 0 && maxCount > 1)) {
		return false
	}
	if k := pickAnyKey(c.respInstKeys[sender]); k != "" {
		c.deleteMDNSInstLocked(k)
		return true
	}
	return false
}

// recordHostIPLocked ingests one A or AAAA address record (or withdraws
// responderIP's claim on TTL == 0), enforcing per-responder, per-IP, and global
// caps while promoting authoritative self-announcements out of reflected indexes.
func (c *DiscoveryCache) recordHostIPLocked(host, ip, responderIP string, ttl uint32, now time.Time) {
	if host == "" || ip == "" {
		return
	}
	isAuth := responderIP != "" && responderIP == ip
	isTrusted := c.isTrustedReflectorLocked(responderIP)
	if ttl == 0 {
		c.removeHostIPSourceLocked(host, ip, responderIP)
		return
	}
	maxRespHosts := maxMDNSHostsPerResponder
	if isTrusted {
		maxRespHosts = maxMDNSHostsTotal / 2
	}
	if c.hostIPs[host] == nil {
		if responderIP != "" && c.respHostCount[responderIP] >= maxRespHosts {
			return
		}
		if !isAuth && !isTrusted && responderIP != "" && c.respIPHostCount[responderIP][ip] >= maxMDNSReflectedPerSenderTarget {
			return
		}
		if c.ipHostCount[ip] >= maxMDNSServicesPerHost {
			if !c.evictReflectedHostForIPLocked(ip, responderIP, isAuth, isTrusted) {
				return
			}
		}
		if len(c.hostIPs) >= maxMDNSHostsTotal {
			if !c.evictGlobalHostLocked(responderIP, isAuth, isTrusted) {
				return
			}
		}
		c.hostIPs[host] = make(map[string]cachedHostIP)
		if responderIP != "" {
			c.hostOwner[host] = responderIP
			c.respHostCount[responderIP]++
			c.allHostBuckets.inc(responderIP)
			addNestedSet(c.respHostKeys, responderIP, host)
			if !isAuth {
				c.hostReflected[host] = true
				c.reflHostBuckets.inc(responderIP)
				addNestedSet(c.respReflHostKeys, responderIP, host)
			}
		}
	}
	sources := c.hostIPs[host][ip]
	if sources == nil {
		if !isAuth && !isTrusted && responderIP != "" && c.respIPHostCount[responderIP][ip] >= maxMDNSReflectedPerSenderTarget {
			return
		}
		if c.ipHostCount[ip] >= maxMDNSServicesPerHost {
			if !c.evictReflectedHostForIPLocked(ip, responderIP, isAuth, isTrusted) {
				return
			}
		}
		if len(c.hostIPs[host]) >= maxMDNSIPsPerHost {
			evicted := ""
			if isAuth || isTrusted {
				for candIP, candEntry := range c.hostIPs[host] {
					if _, auth := candEntry[candIP]; !auth && (evicted == "" || candIP > evicted) {
						evicted = candIP
					}
				}
			}
			if evicted == "" {
				return
			}
			owner := c.hostOwner[host]
			delete(c.hostIPs[host], evicted)
			decCountMap(c.ipHostCount, evicted)
			delNestedSet(c.ipReflHosts, evicted, host)
			decNestedCount(c.respIPHostCount, owner, evicted)
		}
		c.ipHostCount[ip]++
		if !isAuth {
			addNestedSet(c.ipReflHosts, ip, host)
			incNestedCount(c.respIPHostCount, c.hostOwner[host], ip)
		}
		sources = make(cachedHostIP)
		c.hostIPs[host][ip] = sources
	} else if _, exists := sources[responderIP]; !exists {
		if len(sources) >= maxMDNSRespondersPerAddress {
			// A self-announcement can displace any relay. A trusted
			// reflector can displace an untrusted source.
			var evict string
			for other, expiry := range sources {
				if other == ip {
					continue
				}
				if !now.Before(expiry) || ((isAuth || isTrusted) && !c.isTrustedReflectorLocked(other)) {
					evict = other
					break
				}
				if isAuth {
					evict = other
				}
			}
			if evict == "" {
				return
			}
			delete(sources, evict)
		}
		if isAuth {
			// A self-announcement upgrades this (host, ip) binding from reflected to authoritative.
			delNestedSet(c.ipReflHosts, ip, host)
			decNestedCount(c.respIPHostCount, c.hostOwner[host], ip)
		}
	}
	sources[responderIP] = now.UTC().Add(time.Duration(ttl) * time.Second)
	if isAuth && c.hostReflected[host] {
		delete(c.hostReflected, host)
		if owner := c.hostOwner[host]; owner != "" {
			c.reflHostBuckets.dec(owner)
			delNestedSet(c.respReflHostKeys, owner, host)
		}
	}
}

// removeHostIPSourceLocked withdraws only responderIP's claim on (host, ip),
// deleting the host when empty or demoting remaining third-party claims back
// into the reflected indexes if the authoritative owner withdrew.
func (c *DiscoveryCache) removeHostIPSourceLocked(host, ip, responderIP string) {
	sources := c.hostIPs[host][ip]
	if _, ok := sources[responderIP]; !ok {
		return
	}
	delete(sources, responderIP)
	owner := c.hostOwner[host]
	if len(sources) == 0 {
		delete(c.hostIPs[host], ip)
		decCountMap(c.ipHostCount, ip)
		if responderIP != ip {
			delNestedSet(c.ipReflHosts, ip, host)
			decNestedCount(c.respIPHostCount, owner, ip)
		}
		if len(c.hostIPs[host]) == 0 {
			c.deleteHostLocked(host)
			return
		}
	} else if responderIP == ip {
		// Only relayed claims remain for (host, ip); re-index it as reflected.
		addNestedSet(c.ipReflHosts, ip, host)
		incNestedCount(c.respIPHostCount, owner, ip)
	}
	if responderIP == ip {
		// If no other address under host still has an authoritative self-claim,
		// mark the host reflected so it becomes eligible for reflected eviction.
		for addr, remaining := range c.hostIPs[host] {
			if _, auth := remaining[addr]; auth {
				return
			}
		}
		c.hostReflected[host] = true
		c.reflHostBuckets.inc(owner)
		addNestedSet(c.respReflHostKeys, owner, host)
	}
}

// ensureMDNSInstLocked looks up or admits a cached service instance under key,
// enforcing per-responder, unresolved, per-target, and global anti-DoS caps and
// updating all secondary accounting indexes on insertion.
func (c *DiscoveryCache) ensureMDNSInstLocked(key, svcType, instance, responderIP, observerIface, observerVLAN string, targetIPs []string, ttl uint32) *cachedMDNSInst {
	inst := c.mdnsInst[key]
	if inst == nil {
		if ttl == 0 {
			return nil
		}
		incomingIsTrusted := c.isTrustedReflectorLocked(responderIP)
		maxPerResp := maxMDNSServicesPerResponder
		if incomingIsTrusted {
			maxPerResp = maxMDNSServicesTotal / 2
		}
		if responderIP != "" && c.respInstCount[responderIP] >= maxPerResp {
			return nil
		}
		incomingIsAuth := responderIP != "" && containsString(targetIPs, responderIP)
		incomingIsSink := isMDNSZeroByteSink(svcType)
		if len(targetIPs) == 0 {
			if responderIP != "" && c.respUnresolvedCount[responderIP] >= maxMDNSServicesPerHost {
				return nil
			}
		} else {
			if !incomingIsAuth && !incomingIsTrusted && responderIP != "" {
				allOverSenderTargetCap := true
				for _, tip := range targetIPs {
					if c.respTargetInstCount[responderIP][tip] < maxMDNSReflectedPerSenderTarget {
						allOverSenderTargetCap = false
						break
					}
				}
				if allOverSenderTargetCap {
					return nil
				}
			}
			for _, tip := range targetIPs {
				if c.targetInstCount[tip] >= maxMDNSServicesPerHost {
					c.evictReflectedInstForTargetLocked(tip, responderIP, incomingIsAuth, incomingIsTrusted, incomingIsSink)
				}
			}
			allAtCap := true
			for _, tip := range targetIPs {
				if c.targetInstCount[tip] < maxMDNSServicesPerHost {
					allAtCap = false
					break
				}
			}
			if allAtCap {
				return nil
			}
		}
		if len(c.mdnsInst) >= maxMDNSServicesTotal {
			if !c.evictGlobalMDNSInstLocked(responderIP, incomingIsAuth, incomingIsTrusted) {
				return nil
			}
		}
		inst = &cachedMDNSInst{
			svc: MDNSService{
				Type:              svcType,
				Instance:          instance,
				Transport:         mdnsRealTransport(svcType),
				ResponderIP:       responderIP,
				ObserverInterface: observerIface,
				ObserverVLAN:      observerVLAN,
			},
			createdBy: responderIP,
		}
		if responderIP != "" {
			c.respInstCount[responderIP]++
			c.allInstBuckets.inc(responderIP)
			addNestedSet(c.respInstKeys, responderIP, key)
		}
		if len(targetIPs) == 0 {
			if responderIP != "" {
				inst.countedUnresolved = true
				c.respUnresolvedCount[responderIP]++
			}
		} else {
			inst.countedTargetIPs = append([]string(nil), targetIPs...)
			for _, tip := range targetIPs {
				c.targetInstCount[tip]++
			}
		}
		c.mdnsInst[key] = inst
		if !incomingIsAuth {
			c.indexReflectedInstLocked(key, inst)
		}
	} else {
		if inst.svc.Type == "" {
			inst.svc.Type = svcType
			inst.svc.Transport = mdnsRealTransport(svcType)
		}
		if inst.svc.Instance == "" {
			inst.svc.Instance = instance
		}
	}
	return inst
}

// mdnsRealTransport returns the actual L4 transport for a DNS-SD service type.
// Matter operational discovery advertises `_matter._tcp` per spec while using
// UDP for operational MRP sessions, so it MUST NOT be fed to the TCP dialer.
func mdnsRealTransport(svcType string) string {
	low := strings.ToLower(strings.TrimSpace(svcType))
	if low == "_matter._tcp" || strings.HasSuffix(low, "._udp") {
		return "udp"
	}
	return "tcp"
}

// isMDNSRawPrintSink reports whether a DNS-SD type represents a raw print sink
// that must never receive generic application-layer probe bytes.
func isMDNSRawPrintSink(svcType string) bool {
	low := strings.ToLower(strings.TrimSpace(svcType))
	return low == "_pdl-datastream._tcp" || low == "_pdl-datastream._udp" || low == "_printer._tcp"
}

// isMDNSRawSerialSink reports whether a DNS-SD type represents a raw UART or
// Ethernet Zigbee coordinator serial bridge that must remain connect-only so
// TLS ClientHello or banner probe bytes are never injected into the radio stream.
func isMDNSRawSerialSink(svcType string) bool {
	low := strings.ToLower(strings.TrimSpace(svcType))
	switch low {
	case "_slzb-06._tcp", "_uzg-01._tcp", "_smlight._tcp", "_esphome-uart._tcp", "_zigbee-coordinator._tcp":
		return true
	default:
		return false
	}
}

// isMDNSZeroByteSink reports whether a DNS-SD type requires strict connect-only
// zero-byte probing (raw print sinks and raw serial/Zigbee UART bridges).
func isMDNSZeroByteSink(svcType string) bool {
	return isMDNSRawPrintSink(svcType) || isMDNSRawSerialSink(svcType)
}

// isWellKnownSerialSinkPort reports whether port is a standard Ethernet Zigbee
// or serial-coordinator socket port (SLZB-06 / UZG-01 / ZigStar / ZB-GW03).
func isWellKnownSerialSinkPort(port int) bool {
	switch port {
	case 6638, 6639, 20108:
		return true
	default:
		return false
	}
}

// shouldProtectMDNSSinkPort honors self-announced sinks, and trusts configured
// reflectors for serial bridges and JetDirect print ports. A port number alone
// does not establish that a serial endpoint accepts another protocol's bytes.
func shouldProtectMDNSSinkPort(svcType string, port int, authoritative, trustedReflector bool) bool {
	if port <= 0 || !isMDNSZeroByteSink(svcType) {
		return false
	}
	return authoritative || trustedReflector && (isMDNSRawSerialSink(svcType) || (port >= 9100 && port <= 9107))
}

// PruneExpired drops expired address claims and service instances with no live records.
func (c *DiscoveryCache) PruneExpired(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, inst := range c.mdnsInst {
		if !inst.ptr.live(now) && !inst.srv.live(now) && !inst.txt.live(now) {
			c.deleteMDNSInstLocked(k)
		}
	}
	for host, ipMap := range c.hostIPs {
		for ip, sources := range ipMap {
			for responder, expiry := range sources {
				if !now.Before(expiry) {
					c.removeHostIPSourceLocked(host, ip, responder)
				}
			}
		}
	}
}

// Snapshot builds a point-in-time LANDiscovery view from all non-expired,
// non-withdrawn records in the cache.
func (c *DiscoveryCache) Snapshot(now time.Time) *LANDiscovery {
	res := &LANDiscovery{UPnP: make(map[string][]UPnPDevice), WSDiscovery: make(map[string][]WSDiscoveryRecord)}
	c.snapshotMDNS(res, now, nil)
	res.collectPortHints()
	return res
}

// snapshotMDNS filters advertisements and sink guards by target address, including
// reflected targets. Browse-only advertisements use the responder address for exclusion.
func (c *DiscoveryCache) snapshotMDNS(res *LANDiscovery, now time.Time, excluded map[string]struct{}) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	res.MDNS = make(map[string][]MDNSService)
	res.RawPrintIPs = make(map[string]map[int]struct{})
	res.Unavailable = maps.Clone(c.unavail)

	byIP := make(map[string][]MDNSService)
	seenIdx := make(map[string]int)

	for _, inst := range c.mdnsInst {
		svc := inst.svc
		ptrLive, srvLive, txtLive := inst.ptr.live(now), inst.srv.live(now), inst.txt.live(now)
		if !ptrLive && !srvLive && !txtLive {
			continue
		}
		var ips []string
		addresses := c.hostIPs[svc.TargetHost]
		for ip, sources := range addresses {
			until := sources.supportedUntil(ip, inst.createdBy)
			if !now.Before(until) || isExcludedIP(ip, excluded) {
				continue
			}
			ips = append(ips, ip)
			// A timed-out sink SRV can still suppress writes while the instance and
			// address have supporting records. Only a live SRV advertises a port.
			if inst.srv.ttl != 0 && svc.Port > 0 && isMDNSZeroByteSink(svc.Type) {
				source, _ := netip.ParseAddr(inst.createdBy)
				target, _ := netip.ParseAddr(ip)
				uncertainSink := source.Is6() && source.IsLinkLocalUnicast() && target.Is6() && !target.IsLinkLocalUnicast()
				if uncertainSink || shouldProtectMDNSSinkPort(svc.Type, svc.Port, ip == inst.createdBy, c.isTrustedReflectorLocked(inst.createdBy)) {
					if res.RawPrintIPs[ip] == nil {
						res.RawPrintIPs[ip] = make(map[int]struct{})
					}
					res.RawPrintIPs[ip][svc.Port] = struct{}{}
				}
			}
		}
		life := inst.srv
		if !srvLive {
			// A browse PTR identifies an instance, not its port or a reflector's host
			if !ptrLive || isExcludedIP(inst.createdBy, excluded) || (svc.TargetHost != "" && !containsString(ips, inst.createdBy)) {
				continue
			}
			life = inst.ptr
			svc.Port, svc.TargetHost = 0, ""
			ips = []string{inst.createdBy}
		}
		if len(ips) == 0 {
			continue
		}
		expiry := life.expires()
		svc.validUntil = expiry
		if !txtLive {
			svc.TXT = nil
		} else if until := inst.txt.expires(); len(svc.TXT) > 0 && until.Before(svc.validUntil) {
			svc.validUntil = until
		}
		if until := inst.ptr.expires(); ptrLive && until.Before(svc.validUntil) {
			svc.validUntil = until
		}
		for _, ip := range ips {
			until := addresses[ip].supportedUntil(ip, inst.createdBy)
			if until.IsZero() || !until.Before(svc.validUntil) {
				continue
			}
			if svc.targetExpiries == nil {
				svc.targetExpiries = make(map[string]time.Time)
			}
			svc.targetExpiries[ip] = until
		}
		svc.ObservedAt, svc.TTLSeconds, svc.ExpiresAt = &life.observed, life.ttl, &expiry
		sort.Strings(ips)
		svc.TargetIPs = ips
		svc.AddressFamily = IPFamily(ips)
		for _, ip := range ips {
			svc.Reflected = inst.createdBy != ip
			svc.TrustedReflector = svc.Reflected && c.isTrustedReflectorLocked(inst.createdBy)
			key := strings.ToLower(ip + "|" + svc.ObserverVLAN + "|" + svc.Type + "|" + svc.Instance)
			if idx, ok := seenIdx[key]; ok {
				if preferMDNSService(svc, byIP[ip][idx]) {
					byIP[ip][idx] = svc
				}
			} else {
				seenIdx[key] = len(byIP[ip])
				byIP[ip] = append(byIP[ip], svc)
			}
		}
	}

	for ip, list := range byIP {
		// Prefer authoritative services and sinks when limiting display records per target
		sort.Slice(list, func(i, j int) bool {
			if list[i].Reflected != list[j].Reflected {
				return !list[i].Reflected
			}
			if list[i].TrustedReflector != list[j].TrustedReflector {
				return list[i].TrustedReflector
			}
			iSink := isMDNSZeroByteSink(list[i].Type)
			jSink := isMDNSZeroByteSink(list[j].Type)
			if iSink != jSink {
				return iSink
			}
			if list[i].Type != list[j].Type {
				return list[i].Type < list[j].Type
			}
			if list[i].Port != list[j].Port {
				return list[i].Port < list[j].Port
			}
			return list[i].Instance < list[j].Instance
		})
		if len(list) > maxMDNSServicesPerHost {
			list = list[:maxMDNSServicesPerHost]
		}
		res.MDNS[ip] = slices.Clone(list)
		sort.Slice(res.MDNS[ip], func(i, j int) bool {
			if res.MDNS[ip][i].Type != res.MDNS[ip][j].Type {
				return res.MDNS[ip][i].Type < res.MDNS[ip][j].Type
			}
			if res.MDNS[ip][i].Port != res.MDNS[ip][j].Port {
				return res.MDNS[ip][i].Port < res.MDNS[ip][j].Port
			}
			return res.MDNS[ip][i].Instance < res.MDNS[ip][j].Instance
		})
	}
}

// preferMDNSService reports whether a should replace b when deduplicating the
// same service instance: entries with a populated TargetHost beat PTR-only
// entries, followed by authoritative over reflected, trusted over untrusted
// reflectors, and a deterministic ResponderIP tie-break.
func preferMDNSService(a, b MDNSService) bool {
	if (a.TargetHost == "") != (b.TargetHost == "") {
		return a.TargetHost != ""
	}
	if a.Reflected != b.Reflected {
		return !a.Reflected
	}
	if a.TrustedReflector != b.TrustedReflector {
		return a.TrustedReflector
	}
	return a.ResponderIP < b.ResponderIP
}

// IPFamily reports ipv4, ipv6, dual, or an empty string for an unknown family.
func IPFamily(ips []string) string {
	hasV4, hasV6 := false, false
	for _, s := range ips {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		if ip.Unmap().Is4() {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	switch {
	case hasV4 && hasV6:
		return "dual"
	case hasV6:
		return "ipv6"
	case hasV4:
		return "ipv4"
	default:
		return ""
	}
}

// safetyIPKey ignores interface zones for exclusions and zero-byte guards, not identity or routing.
func safetyIPKey(raw string) string {
	ip, _, _ := strings.Cut(canonicalIPKey(raw), "%")
	return ip
}

// isExcludedIP reports whether ip matches any entry in excluded either verbatim
// or after canonical IP normalization (e.g., IPv4-mapped IPv6 or shorthand IPv6).
func isExcludedIP(ip string, excluded map[string]struct{}) bool {
	if len(excluded) == 0 || ip == "" {
		return false
	}
	if _, ok := excluded[ip]; ok {
		return true
	}
	canon := safetyIPKey(ip)
	if canon == "" {
		return false
	}
	if _, ok := excluded[canon]; ok {
		return true
	}
	for ex := range excluded {
		if safetyIPKey(ex) == canon {
			return true
		}
	}
	return false
}

// discoverLAN runs bounded concurrent mDNS, SSDP, and WS-Discovery multicast
// sweeps. SSDP advertisements provide observations, not active probe targets.
func discoverLAN(ctx context.Context, excluded map[string]struct{}, allowedSubnets []netip.Prefix, trustedReflectors []string) *LANDiscovery {
	listenCtx, cancelListen := context.WithTimeout(ctx, discoveryWindow+200*time.Millisecond)
	defer cancelListen()

	cache := NewDiscoveryCache()
	cache.SetTrustedReflectors(trustedReflectors)
	res := new(LANDiscovery)
	var wg sync.WaitGroup

	wg.Add(3)
	go func() {
		defer wg.Done()
		collectMDNSIntoCache(listenCtx, cache)
		cache.snapshotMDNS(res, time.Now(), excluded)
	}()
	go func() {
		defer wg.Done()
		res.UPnP = discoverSSDP(listenCtx, excluded, allowedSubnets)
	}()
	go func() {
		defer wg.Done()
		res.WSDiscovery = discoverWSD(listenCtx, allowedSubnets, excluded)
		if res.WSDiscovery == nil {
			res.WSDiscovery = make(map[string][]WSDiscoveryRecord)
		}
	}()
	wg.Wait()

	res.collectPortHints()
	return res.at(time.Now())
}

// collectMDNSIntoCache runs concurrent IPv4 and IPv6 multicast DNS-SD browse
// passes into cache.
func collectMDNSIntoCache(ctx context.Context, cache *DiscoveryCache) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		collectMDNSFamily(ctx, cache, "udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0}, mdnsMulticastAddr, "mdns-ipv4")
	}()
	// Best-effort IPv6 sweep; records unavailability when the host lacks IPv6 multicast.
	wg.Add(1)
	go func() {
		defer wg.Done()
		collectMDNSFamily(ctx, cache, "udp6", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0}, "[ff02::fb]:5353", "mdns-ipv6")
	}()
	wg.Wait()
}

// collectMDNSFamily sends batched DNS-SD PTR queries over one address family,
// reads responses until the earlier of discoveryWindow or ctx's deadline
// (context cancellation alone need not interrupt an active UDP read), and
// records label as unavailable if binding or multicast transmission fails.
func collectMDNSFamily(ctx context.Context, cache *DiscoveryCache, network string, local *net.UDPAddr, remoteAddr, label string) {
	conn, err := net.ListenUDP(network, local)
	if err != nil {
		cache.MarkUnavailable(label, err.Error())
		return
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr(network, remoteAddr)
	if err != nil {
		cache.MarkUnavailable(label, err.Error())
		return
	}

	sent := false
	for i := 0; i < len(mdnsQueryTypes); i += 10 {
		end := i + 10
		if end > len(mdnsQueryTypes) {
			end = len(mdnsQueryTypes)
		}
		if pkt := buildMDNSQuery(mdnsQueryTypes[i:end]); len(pkt) > 0 {
			if _, werr := conn.WriteToUDP(pkt, dst); werr == nil {
				sent = true
			}
		}
	}
	if !sent {
		cache.MarkUnavailable(label, "multicast send failed")
		return
	}

	deadline := time.Now().Add(discoveryWindow)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)

	buf := make([]byte, 8192)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if n < 12 || src == nil || src.IP == nil {
			continue
		}
		cache.IngestMDNSPacket(buf[:n], src.IP.String(), src.Zone, "", time.Now().UTC())
	}
}

// buildMDNSQuery encodes a standard RFC 6762 PTR question packet for names.
func buildMDNSQuery(names []string) []byte {
	var buf bytes.Buffer
	// Header: ID=0, Flags=0 (standard query), QDCOUNT=len(names), AN/NS/AR=0.
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(names)))
	buf.Write(hdr)
	for _, name := range names {
		for _, lbl := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if len(lbl) == 0 || len(lbl) > 63 {
				continue
			}
			buf.WriteByte(byte(len(lbl)))
			buf.WriteString(lbl)
		}
		buf.WriteByte(0x00)
		// QTYPE=PTR (12), QCLASS=IN (1) with unicast-response bit (0x8001) so
		// responders can reply directly without flooding the LAN.
		buf.Write([]byte{0x00, 0x0c, 0x80, 0x01})
	}
	return buf.Bytes()
}

type dnsRecord struct {
	name              string
	rrType            uint16
	ttl               uint32
	port              int
	target            string
	ipv4              string
	ipv6              string
	txt               []string
	srvPriorityWeight uint32
	txtDigest         [sha256.Size]byte
}

// parseDNSPacket decodes Answer and Additional resource records from a raw
// DNS/mDNS UDP datagram with full RFC 1035 name pointer decompression, TTL,
// IPv4 A, and IPv6 AAAA extraction.
func parseDNSPacket(pkt []byte) []dnsRecord {
	if len(pkt) < 12 || len(pkt) > 65535 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	nsCount := int(binary.BigEndian.Uint16(pkt[8:10]))
	arCount := int(binary.BigEndian.Uint16(pkt[10:12]))

	if qdCount > maxDNSQuestionsPerPacket {
		return nil
	}
	off := 12
	for range qdCount {
		var ok bool
		_, off, ok = readDNSName(pkt, off)
		if !ok || off+4 > len(pkt) {
			return nil
		}
		off += 4
	}

	totalRR := anCount + nsCount + arCount
	if totalRR > maxDNSRecordsPerPacket {
		totalRR = maxDNSRecordsPerPacket
	}
	var out []dnsRecord
	for range totalRR {
		name, nextOff, ok := readDNSName(pkt, off)
		if !ok || nextOff+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[nextOff : nextOff+2])
		ttl := binary.BigEndian.Uint32(pkt[nextOff+4 : nextOff+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[nextOff+8 : nextOff+10]))
		rdataOff := nextOff + 10
		if rdataOff+rdLen > len(pkt) {
			break
		}
		off = rdataOff + rdLen

		switch rrType {
		case 1: // A
			if rdLen == 4 {
				ip := net.IP(pkt[rdataOff : rdataOff+4]).String()
				out = append(out, dnsRecord{name: name, rrType: 1, ttl: ttl, ipv4: ip})
			}
		case 28: // AAAA
			if rdLen == 16 {
				ip := net.IP(pkt[rdataOff : rdataOff+16]).String()
				out = append(out, dnsRecord{name: name, rrType: 28, ttl: ttl, ipv6: ip})
			}
		case 12: // PTR
			if target, _, ok := readDNSName(pkt, rdataOff); ok {
				out = append(out, dnsRecord{name: name, rrType: 12, ttl: ttl, target: target})
			}
		case 33: // SRV
			if rdLen >= 7 {
				priorityWeight := binary.BigEndian.Uint32(pkt[rdataOff : rdataOff+4])
				port := int(binary.BigEndian.Uint16(pkt[rdataOff+4 : rdataOff+6]))
				if target, _, ok := readDNSName(pkt, rdataOff+6); ok {
					out = append(out, dnsRecord{name: name, rrType: 33, ttl: ttl, port: port, target: target, srvPriorityWeight: priorityWeight})
				}
			}
		case 16: // TXT
			var pairs []string
			pos := rdataOff
			end := rdataOff + rdLen
			for pos < end && len(pairs) < maxMDNSTXTEntriesPerRR {
				l := int(pkt[pos])
				pos++
				if l == 0 || pos+l > end {
					break
				}
				pairs = append(pairs, string(pkt[pos:pos+l]))
				pos += l
			}
			// Match goodbyes against the entire wire RDATA without retaining private TXT values
			out = append(out, dnsRecord{name: name, rrType: 16, ttl: ttl, txt: pairs, txtDigest: sha256.Sum256(pkt[rdataOff:end])})
		}
	}
	return out
}

// readDNSName reads a compressed RFC 1035 domain name starting at off while
// enforcing the RFC 1035 255-byte maximum decompressed wire length.
func readDNSName(pkt []byte, off int) (string, int, bool) {
	var labels []string
	jumped := false
	origNext := off
	steps := 0
	wireLen := 0

	for off < len(pkt) {
		steps++
		if steps > 128 {
			return "", 0, false
		}
		b := pkt[off]
		if b == 0 {
			if !jumped {
				origNext = off + 1
			}
			return strings.Join(labels, "."), origNext, true
		}
		if b&0xc0 == 0xc0 {
			if off+1 >= len(pkt) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3fff)
			if ptr >= len(pkt) {
				return "", 0, false
			}
			if !jumped {
				origNext = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		if b&0xc0 != 0 {
			return "", 0, false
		}
		lblLen := int(b)
		if off+1+lblLen > len(pkt) {
			return "", 0, false
		}
		// Account for length octet + label bytes; final root 0x00 octet must still fit in 255 bytes.
		wireLen += 1 + lblLen
		if wireLen >= maxDNSNameWireBytes {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off+1:off+1+lblLen]))
		off += 1 + lblLen
	}
	return "", 0, false
}

// stripLocalSuffix removes any trailing dot and case-insensitive ".local" domain suffix.
func stripLocalSuffix(name string) string {
	trimmed := strings.TrimSuffix(strings.TrimSpace(name), ".")
	if len(trimmed) >= len(".local") && strings.EqualFold(trimmed[len(trimmed)-len(".local"):], ".local") {
		trimmed = trimmed[:len(trimmed)-len(".local")]
	}
	return trimmed
}

// normalizeMDNSType validates and normalizes a DNS-SD service type such as
// "_http._tcp.local." into "_http._tcp", returning "" for non-service names.
func normalizeMDNSType(name string) string {
	n := stripLocalSuffix(name)
	low := strings.ToLower(n)
	if strings.HasPrefix(low, "_") && (strings.HasSuffix(low, "._tcp") || strings.HasSuffix(low, "._udp")) {
		return n
	}
	return ""
}

// extractMDNSTypeFromFull extracts the trailing "_service._proto" type from a
// full DNS-SD instance name (e.g., "Printer._ipp._tcp.local." -> "_ipp._tcp").
func extractMDNSTypeFromFull(full string) string {
	trimmed := stripLocalSuffix(full)
	parts := strings.Split(trimmed, ".")
	if len(parts) >= 2 {
		proto := strings.ToLower(parts[len(parts)-1])
		if strings.HasPrefix(parts[len(parts)-2], "_") && (proto == "_tcp" || proto == "_udp") {
			return parts[len(parts)-2] + "." + parts[len(parts)-1]
		}
	}
	return ""
}

// extractMDNSInstance returns the bounded instance label preceding svcType in
// a full DNS-SD name, truncated to 80 bytes.
func extractMDNSInstance(full, svcType string) string {
	trimmed := stripLocalSuffix(full)
	if svcType != "" {
		suffix := "." + svcType
		if len(trimmed) >= len(suffix) && strings.EqualFold(trimmed[len(trimmed)-len(suffix):], suffix) {
			trimmed = trimmed[:len(trimmed)-len(suffix)]
		}
	}
	if len(trimmed) > 80 {
		trimmed = trimmed[:80]
	}
	return trimmed
}

// filterMDNSTXT retains bounded, allowlisted key-value pairs from one TXT record.
func filterMDNSTXT(incoming []string) []string {
	byKey := make(map[string]string, len(incoming))
	for _, raw := range incoming {
		k, v, ok := strings.Cut(raw, "=")
		if !ok {
			continue
		}
		kLower := strings.ToLower(strings.TrimSpace(k))
		if _, allowed := safeMDNSTXTKeys[kLower]; !allowed {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) > 64 {
			v = v[:64]
		}
		byKey[kLower] = v
	}
	out := make([]string, 0, len(byKey))
	for k, v := range byKey {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	totalBytes := 0
	kept := out[:0]
	for _, entry := range out {
		if totalBytes+len(entry) > maxMDNSTXTBytesPerInst && len(kept) > 0 {
			break
		}
		totalBytes += len(entry)
		kept = append(kept, entry)
	}
	return kept
}

type ssdpHit struct {
	ip       string
	st       string
	sts      []string
	server   string
	location string
}

// ssdpCollector deduplicates raw SSDP responses by (ip, location) and enforces
// per-IP, per-IGD, and global anti-DoS caps while preserving gateway IGD hits.
type ssdpCollector struct {
	// excluded holds canonical responder addresses to omit before parsing packets.
	excluded map[string]struct{}

	// allowedSubnets adds site prefixes to the built-in local responder ranges.
	allowedSubnets []netip.Prefix

	hitsByLoc       map[string]ssdpHit
	locCountByIP    map[string]int
	igdLocCountByIP map[string]int
	noLocHits       map[string][]ssdpHit
	seenNoLoc       map[string]struct{}
	totalNoLoc      int
}

// newSSDPCollector creates a collector scoped to the site's allowed responders.
func newSSDPCollector(excluded map[string]struct{}, allowedSubnets []netip.Prefix) *ssdpCollector {
	blocked := make(map[string]struct{}, len(excluded))
	for ip := range excluded {
		blocked[canonicalIPKey(ip)] = struct{}{}
	}
	return &ssdpCollector{
		excluded:        blocked,
		allowedSubnets:  allowedSubnets,
		hitsByLoc:       make(map[string]ssdpHit),
		locCountByIP:    make(map[string]int),
		igdLocCountByIP: make(map[string]int),
		noLocHits:       make(map[string][]ssdpHit),
		seenNoLoc:       make(map[string]struct{}),
	}
}

func isSSDPGatewayST(st string) bool {
	low := strings.ToLower(strings.TrimSpace(st))
	return strings.Contains(low, "internetgatewaydevice") ||
		strings.Contains(low, "wanipconnection") ||
		strings.Contains(low, "wanpppconnection") ||
		strings.Contains(low, "wancommoninterfaceconfig")
}

func hitHasGatewayST(h ssdpHit) bool {
	if isSSDPGatewayST(h.st) {
		return true
	}
	for _, s := range h.sts {
		if isSSDPGatewayST(s) {
			return true
		}
	}
	return false
}

// evictForFairness makes room for a new SSDP LOCATION from incomingIP when the
// global table is full. It applies max-min fairness across responder IPs so a
// multi-source flooder holding multiple slots per IP (including forged IGD
// locations) cannot starve new devices or the real gateway's IGD.
func (c *ssdpCollector) evictForFairness(incomingIP string, incomingIsIGD bool) bool {
	incomingCount := c.locCountByIP[incomingIP]
	maxCount := 0
	igdCount := 0
	for _, h := range c.hitsByLoc {
		if hitHasGatewayST(h) {
			igdCount++
			continue
		}
		if cnt := c.locCountByIP[h.ip]; cnt > maxCount {
			maxCount = cnt
		}
	}

	canEvictByFairness := maxCount > 0 && (maxCount > incomingCount+1 || (incomingCount == 0 && maxCount > 1))
	canEvictForIGD := maxCount > 0 && incomingIsIGD && igdCount < maxSSDPIGDReservedSlots
	if canEvictByFairness || canEvictForIGD {
		// Choose a deterministic non-IGD victim from an IP holding maxCount entries.
		victimKey := ""
		for k, h := range c.hitsByLoc {
			if hitHasGatewayST(h) {
				continue
			}
			if c.locCountByIP[h.ip] != maxCount {
				continue
			}
			if victimKey == "" || k > victimKey {
				victimKey = k
			}
		}
		if victimKey != "" {
			victimIP := c.hitsByLoc[victimKey].ip
			delete(c.hitsByLoc, victimKey)
			decCountMap(c.locCountByIP, victimIP)
			return true
		}
	}

	// Fallback: when non-IGD eviction cannot make room (for example, a forged
	// IGD-labelled flood filling the table), evict an excess IGD entry from a
	// sender holding more than one IGD LOCATION.
	incomingIGDCount := c.igdLocCountByIP[incomingIP]
	maxIGDPerIP := 0
	for _, h := range c.hitsByLoc {
		if !hitHasGatewayST(h) {
			continue
		}
		if cnt := c.igdLocCountByIP[h.ip]; cnt > maxIGDPerIP {
			maxIGDPerIP = cnt
		}
	}
	if maxIGDPerIP <= 1 || !(incomingCount == 0 || maxIGDPerIP > incomingIGDCount+1) {
		return false
	}
	victimKey := ""
	victimTotal := 0
	for k, h := range c.hitsByLoc {
		if !hitHasGatewayST(h) || c.igdLocCountByIP[h.ip] != maxIGDPerIP {
			continue
		}
		tot := c.locCountByIP[h.ip]
		if victimKey == "" || tot > victimTotal || (tot == victimTotal && k > victimKey) {
			victimKey = k
			victimTotal = tot
		}
	}
	if victimKey == "" {
		return false
	}
	victimIP := c.hitsByLoc[victimKey].ip
	delete(c.hitsByLoc, victimKey)
	decCountMap(c.locCountByIP, victimIP)
	decCountMap(c.igdLocCountByIP, victimIP)
	return true
}

// ingest parses one raw SSDP datagram from ip, deduplicating LOCATION hits by
// (ip, location) and no-LOCATION hits by (ip, st, server). When an existing
// non-IGD location receives an InternetGatewayDevice ST, it upgrades the entry
// and charges igdLocCountByIP only while within maxSSDPIGDLocHitsPerIP.
func (c *ssdpCollector) ingest(ip, raw string) {
	if _, blocked := c.excluded[ip]; blocked || raw == "" || !isAllowedProbeIPWithSubnets(ip, c.allowedSubnets) {
		return
	}
	hdrs := parseSSDPHeaders(raw)
	st := hdrs["st"]
	if st == "" {
		st = hdrs["nt"]
	}
	loc := hdrs["location"]
	srv := hdrs["server"]
	if loc != "" {
		key := ip + "|" + loc
		incomingIsIGD := isSSDPGatewayST(st)
		if cur, exists := c.hitsByLoc[key]; exists {
			wasIGD := hitHasGatewayST(cur)
			allowST := st != "" && (wasIGD || !incomingIsIGD || c.igdLocCountByIP[ip] < maxSSDPIGDLocHitsPerIP)
			if allowST && len(cur.sts) < maxSSDPSTsPerLocation {
				dup := false
				for _, prev := range cur.sts {
					if prev == st {
						dup = true
						break
					}
				}
				if !dup {
					cur.sts = append(cur.sts, st)
				}
			}
			if allowST && cur.st == "" {
				cur.st = st
			}
			if !wasIGD && hitHasGatewayST(cur) {
				c.igdLocCountByIP[ip]++
			}
			if cur.server == "" && srv != "" {
				cur.server = srv
			}
			c.hitsByLoc[key] = cur
			return
		}
		if c.locCountByIP[ip] >= maxSSDPLocHitsPerIP {
			return
		}
		if incomingIsIGD && c.igdLocCountByIP[ip] >= maxSSDPIGDLocHitsPerIP {
			return
		}
		if len(c.hitsByLoc) >= maxSSDPLocHitsTotal && !c.evictForFairness(ip, incomingIsIGD) {
			return
		}
		var sts []string
		if st != "" {
			sts = []string{st}
		}
		c.hitsByLoc[key] = ssdpHit{ip: ip, st: st, sts: sts, server: srv, location: loc}
		c.locCountByIP[ip]++
		if incomingIsIGD {
			c.igdLocCountByIP[ip]++
		}
		return
	}
	if st == "" && srv == "" {
		return
	}
	dedupKey := ip + "|" + st + "|" + srv
	if _, dup := c.seenNoLoc[dedupKey]; dup {
		return
	}
	if len(c.noLocHits[ip]) >= maxSSDPNoLocHitsPerIP || c.totalNoLoc >= maxSSDPNoLocHitsTotal {
		return
	}
	c.seenNoLoc[dedupKey] = struct{}{}
	c.noLocHits[ip] = append(c.noLocHits[ip], ssdpHit{ip: ip, st: st, server: srv})
	c.totalNoLoc++
}

// result returns advertisements grouped by responder. Only the port of a same-host
// LOCATION enters the result; the collector never requests a description.
func (c *ssdpCollector) result() map[string][]UPnPDevice {
	out := make(map[string][]UPnPDevice)
	add := func(h ssdpHit) {
		st, services := mergedSSDPSTs(h)
		out[h.ip] = append(out[h.ip], UPnPDevice{
			ST:            st,
			Server:        h.server,
			Port:          sameHostURLPort(h.location, h.ip),
			ServiceTypes:  services,
			AddressFamily: ipFamilyOf(h.ip),
		})
	}
	for _, hits := range c.noLocHits {
		for _, h := range hits {
			add(h)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(c.hitsByLoc)) {
		add(c.hitsByLoc[key])
	}
	return out
}

// discoverSSDP sends one multicast M-SEARCH and collects UDP advertisements
// until the earlier of discoveryWindow or the context deadline.
func discoverSSDP(ctx context.Context, excluded map[string]struct{}, allowedSubnets []netip.Prefix) map[string][]UPnPDevice {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr("udp4", ssdpMulticastAddr)
	if err != nil {
		return nil
	}
	msearch := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: ssdp:all\r\n\r\n"
	_, _ = conn.WriteToUDP([]byte(msearch), dst)

	deadline := time.Now().Add(discoveryWindow)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)

	collector := newSSDPCollector(excluded, allowedSubnets)
	buf := make([]byte, 4096)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		if src == nil || src.IP == nil || n == 0 {
			continue
		}
		collector.ingest(src.IP.String(), string(buf[:n]))
	}
	return collector.result()
}

// mergedSSDPSTs deduplicates an ssdpHit's primary ST and accumulated STs into
// a space-separated summary string plus any UPnP ":service:" URNs.
func mergedSSDPSTs(h ssdpHit) (string, []string) {
	var list []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		list = append(list, s)
	}
	add(h.st)
	for _, s := range h.sts {
		add(s)
	}
	if len(list) == 0 {
		return "", nil
	}
	var extraSvcs []string
	for _, s := range list {
		if strings.Contains(strings.ToLower(s), ":service:") {
			extraSvcs = append(extraSvcs, s)
		}
	}
	return strings.Join(list, " "), extraSvcs
}

// parseSSDPHeaders parses raw SSDP header lines into a lowercase-keyed map,
// keeping the first non-empty value for each key and capping value lengths.
func parseSSDPHeaders(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if key != "" && out[key] == "" {
			val := strings.TrimSpace(v)
			limit := maxSSDPHeaderLen
			if key == "location" {
				limit = maxSSDPLocationLen
			}
			if len(val) > limit {
				val = val[:limit]
			}
			out[key] = val
		}
	}
	return out
}

// sameHostURLPort returns the TCP port of an HTTP(S) URL on the responder's IP.
// It returns zero for invalid URLs, other hosts, or URLs containing userinfo.
func sameHostURLPort(rawURL, responderIP string) int {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.User != nil || u.Host == "" || u.Hostname() != responderIP {
		return 0
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return 0
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return 0
		}
		port = p
	}
	return port
}

// newRandomUUID returns an RFC 4122 version-4 UUID for WS-Discovery MessageID
// headers, falling back to a timestamp seed if crypto/rand fails.
func newRandomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		binary.BigEndian.PutUint64(b[0:8], uint64(time.Now().UnixNano()))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func buildWSDProbeXML() string {
	return `<?xml version="1.0" encoding="utf-8"?>` +
		`<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
		`xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" ` +
		`xmlns:dn="http://www.onvif.org/ver10/network/wsdl">` +
		`<e:Header><w:MessageID>uuid:` + newRandomUUID() + `</w:MessageID>` +
		`<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>` +
		`<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>` +
		`<e:Body><d:Probe/></e:Body></e:Envelope>`
}

// discoverWSD sends one bounded WS-Discovery SOAP Probe to UDP 3702 to detect
// ONVIF NetworkVideoTransmitter cameras and WSD printers/hosts without probing
// arbitrary ports.
func discoverWSD(ctx context.Context, allowedSubnets []netip.Prefix, excluded map[string]struct{}) map[string][]WSDiscoveryRecord {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr("udp4", wsDiscoveryAddr)
	if err != nil {
		return nil
	}
	_, _ = conn.WriteToUDP([]byte(buildWSDProbeXML()), dst)

	deadline := time.Now().Add(discoveryWindow)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)
	return collectWSD(conn.ReadFromUDPAddrPort, allowedSubnets, excluded)
}

// collectWSD admits one match per site responder. Without configured prefixes it
// uses the default LAN probe ranges. Rejected datagrams count toward the read budget.
func collectWSD(read func([]byte) (int, netip.AddrPort, error), allowedSubnets []netip.Prefix, excluded map[string]struct{}) map[string][]WSDiscoveryRecord {
	out := make(map[string][]WSDiscoveryRecord)
	tries := make(map[netip.Addr]uint8)
	buf := make([]byte, maxWSDPacketBytes+1) // distinguish a full packet from an oversized prefix
	for packets := 0; packets < 512 && len(out) < 128; packets++ {
		n, src, err := read(buf)
		if err != nil {
			break
		}
		addr := src.Addr().Unmap()
		if n == 0 || n > maxWSDPacketBytes || !addr.Is4() {
			continue
		}
		if !addr.IsGlobalUnicast() && !addr.IsLinkLocalUnicast() && !addr.IsLoopback() {
			continue
		}
		ip := addr.String()
		if out[ip] != nil || tries[addr] >= 2 {
			continue
		}
		if len(allowedSubnets) == 0 {
			if !isAllowedProbeIPWithSubnets(ip, nil) {
				continue
			}
		} else if !slices.ContainsFunc(allowedSubnets, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			continue
		}
		if isExcludedIP(ip, excluded) {
			continue
		}
		tries[addr]++
		if rec, ok := parseWSDProbeMatch(buf[:n], ip); ok {
			rec.AddressFamily = "ipv4"
			out[ip] = []WSDiscoveryRecord{rec}
		}
	}
	return out
}

// parseWSDProbeMatch extracts bounded metadata and same-host ports from the
// first complete ProbeMatch of an admitted responder. Budgets span repeated elements.
func parseWSDProbeMatch(raw []byte, responderIP string) (WSDiscoveryRecord, bool) {
	if len(raw) > maxWSDPacketBytes {
		return WSDiscoveryRecord{}, false
	}
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rec WSDiscoveryRecord
	var path []string
	var matchDepth int
	types, scopes, addrs := 8, 8, 4
	for range 256 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			n := len(path)
			if matchDepth == 0 && n >= 2 && path[n-2] == "ProbeMatches" && path[n-1] == "ProbeMatch" {
				matchDepth = n
			}
		case xml.EndElement:
			n := len(path)
			if n == matchDepth {
				sort.Strings(rec.Types)
				sort.Strings(rec.Scopes)
				sort.Ints(rec.Ports)
				return rec, len(rec.Types)+len(rec.Scopes)+len(rec.Ports) > 0
			}
			path = path[:n-1]
		case xml.CharData:
			n := len(path)
			if matchDepth == 0 || n != matchDepth+1 {
				continue
			}
			switch path[n-1] {
			case "Types":
				for field := range wsdFields(t, &types, 128) {
					if _, local, ok := strings.Cut(field, ":"); ok {
						field = local
					}
					rec.Types = appendUniqueString(rec.Types, field)
				}
			case "Scopes":
				for field := range wsdFields(t, &scopes, 256) {
					low := strings.ToLower(field)
					if strings.Contains(low, "onvif.org/type/") || strings.Contains(low, "onvif.org/profile/") || strings.Contains(low, "onvif.org/hardware/") {
						rec.Scopes = appendUniqueString(rec.Scopes, field)
					}
				}
			case "XAddrs":
				for field := range wsdFields(t, &addrs, 512) {
					if port := sameHostURLPort(field, responderIP); port != 0 && !slices.Contains(rec.Ports, port) {
						rec.Ports = append(rec.Ports, port)
					}
				}
			}
		}
	}
	return WSDiscoveryRecord{}, false
}

// wsdFields charges each candidate before copying or yielding it. Oversized
// candidates consume a slot but are never truncated into valid identifiers or URLs.
func wsdFields(data []byte, remaining *int, maxBytes int) iter.Seq[string] {
	return func(yield func(string) bool) {
		if *remaining == 0 {
			return
		}
		for token := range bytes.FieldsSeq(data) {
			*remaining--
			if len(token) <= maxBytes && !yield(string(token)) {
				return
			}
			if *remaining == 0 {
				return
			}
		}
	}
}
