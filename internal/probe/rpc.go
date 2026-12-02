// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"time"
)

// rpcBindPort is the standard ONC-RPC portmapper/rpcbind TCP port.
// Overridden in tests to exercise enrichWithNerva dispatch without root privileges.
var rpcBindPort = 111

const (
	rpcRecordLastFragment uint32 = 0x80000000
	rpcRecordLenMask      uint32 = 0x7fffffff

	rpcCallReplyMaxBytes = 4 << 10
	rpcDumpReplyMaxBytes = 64 << 10
	rpcMaxFragments      = 64
	rpcMaxEntries        = 256
	rpcMaxStringBytes    = 1024

	rpcCallXID uint32 = 0x72fe1d13
	rpcDumpXID uint32 = 0x3dd37729

	rpcMsgReply        uint32 = 1
	rpcReplyAccepted   uint32 = 0
	rpcReplyDenied     uint32 = 1
	rpcAcceptSuccess   uint32 = 0
	rpcAcceptProgMism  uint32 = 2
	rpcAcceptMaxStatus uint32 = 5
)

// ONC-RPC v2 TCP calls to program 100000 (portmapper/rpcbind):
// rpcCallPacket probes with an unsupported program version (104316) so portmap
// and rpcbind reply with PROG_MISMATCH containing their supported version range.
// rpcDumpPacket invokes rpcbind v4 RPCBPROC_DUMP (procedure 4).
var (
	rpcCallPacket = []byte{
		0x80, 0x00, 0x00, 0x28, 0x72, 0xfe, 0x1d, 0x13,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x00, 0x01, 0x86, 0xa0, 0x00, 0x01, 0x97, 0x7c,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	rpcDumpPacket = []byte{
		0x80, 0x00, 0x00, 0x28, 0x3d, 0xd3, 0x77, 0x29,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
		0x00, 0x01, 0x86, 0xa0, 0x00, 0x00, 0x00, 0x04,
		0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
)

type rpcBindEntry struct {
	Program uint32
	Version uint32
	NetID   string
	Address string
	Owner   string
}

// probeRPCBind identifies ONC-RPC portmapper/rpcbind listeners on TCP with
// bounded RFC 5531 record-marking reassembly and bounds-checked XDR parsing.
// It replaces Nerva's linuxrpc plugin on port 111, which panics on truncated
// or fragmented RPCBPROC_DUMP responses.
func probeRPCBind(ctx context.Context, ip string, port int, timeout time.Duration) (Service, bool) {
	if ctx.Err() != nil {
		return Service{}, false
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return Service{}, false
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	banner, ok := probeRPCBindConn(conn, deadline)
	if !ok {
		return Service{}, false
	}
	now := time.Now().UTC()
	return Service{
		Port:          port,
		Transport:     "tcp",
		Protocol:      "rpc",
		State:         ServiceStateObservedProtocol,
		AddressFamily: ipFamilyOf(ip),
		IP:            ip,
		ObservedAt:    &now,
		Banner:        sanitizeBanner(banner),
	}, true
}

func probeRPCBindConn(conn net.Conn, deadline time.Time) (string, bool) {
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(rpcCallPacket); err != nil {
		return "", false
	}
	reply, complete, err := readRPCRecord(conn, rpcCallReplyMaxBytes, false)
	if err != nil || !complete {
		return "", false
	}
	acceptStat, body, ok := parseRPCReplyHeader(reply, rpcCallXID)
	if !ok {
		return "", false
	}

	banner := "ONC-RPC"
	canDumpV4 := false
	switch acceptStat {
	case rpcAcceptProgMism:
		if len(body) < 8 {
			return "", false
		}
		low := binary.BigEndian.Uint32(body[0:4])
		high := binary.BigEndian.Uint32(body[4:8])
		if low == 0 || high < low {
			return "", false
		}
		if high <= 10 {
			if low == high {
				banner = fmt.Sprintf("rpcbind v%d", low)
			} else {
				banner = fmt.Sprintf("rpcbind v%d-v%d", low, high)
			}
		} else {
			banner = "rpcbind"
		}
		canDumpV4 = low <= 4 && 4 <= high
	case rpcAcceptSuccess:
		banner = "rpcbind"
		canDumpV4 = true
	}

	// Only request an rpcbind v4 dump when the server advertises v4 support.
	// Any transport failure or truncated dump leaves the confirmed RPC detection intact.
	if canDumpV4 {
		if _, err := conn.Write(rpcDumpPacket); err == nil {
			dumpReply, _, _ := readRPCRecord(conn, rpcDumpReplyMaxBytes, true)
			if entries, full := parseRPCBindDump(dumpReply); len(entries) > 0 {
				if full {
					banner = fmt.Sprintf("%s (%d registered)", banner, len(entries))
				} else {
					banner = fmt.Sprintf("%s (%d+ registered)", banner, len(entries))
				}
			}
		}
	}
	return banner, true
}

// readRPCRecord reassembles an ONC-RPC TCP record-marked message up to maxBytes.
// When allowTruncated is false, oversized fragment headers fail immediately so
// non-RPC banners (such as HTTP responses) are rejected without blocking.
func readRPCRecord(r io.Reader, maxBytes int, allowTruncated bool) ([]byte, bool, error) {
	var out []byte
	var hdr [4]byte
	for range rpcMaxFragments {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return out, false, err
		}
		word := binary.BigEndian.Uint32(hdr[:])
		last := (word & rpcRecordLastFragment) != 0
		fragLen := uint64(word & rpcRecordLenMask)
		if fragLen == 0 {
			if last {
				return out, true, nil
			}
			// RFC 5531 allows zero-length non-final fragments; rpcMaxFragments bounds the loop.
			continue
		}
		rem := uint64(maxBytes - len(out))
		if rem == 0 {
			return out, false, nil
		}
		toRead := fragLen
		truncated := false
		if toRead > rem {
			if !allowTruncated {
				return nil, false, errors.New("RPC fragment exceeds limit")
			}
			toRead = rem
			truncated = true
		}
		chunk := make([]byte, int(toRead))
		n, err := io.ReadFull(r, chunk)
		if n > 0 {
			out = append(out, chunk[:n]...)
		}
		if err != nil {
			return out, false, err
		}
		if truncated {
			return out, false, nil
		}
		if last {
			return out, true, nil
		}
	}
	return out, false, errors.New("too many RPC fragments")
}

// parseRPCReplyHeader validates an ONC-RPC v2 reply header and returns its
// accept_stat (or math.MaxUint32 for MSG_DENIED) and the trailing body slice.
func parseRPCReplyHeader(msg []byte, expectedXID uint32) (uint32, []byte, bool) {
	if len(msg) < 12 {
		return 0, nil, false
	}
	if binary.BigEndian.Uint32(msg[0:4]) != expectedXID {
		return 0, nil, false
	}
	if binary.BigEndian.Uint32(msg[4:8]) != rpcMsgReply {
		return 0, nil, false
	}
	switch binary.BigEndian.Uint32(msg[8:12]) {
	case rpcReplyDenied:
		if len(msg) < 16 {
			return 0, nil, false
		}
		rejectStat := binary.BigEndian.Uint32(msg[12:16])
		if rejectStat > 1 {
			return 0, nil, false
		}
		return math.MaxUint32, msg[16:], true
	case rpcReplyAccepted:
		if len(msg) < 24 {
			return 0, nil, false
		}
		verfLen := uint64(binary.BigEndian.Uint32(msg[16:20]))
		if verfLen > rpcMaxStringBytes {
			return 0, nil, false
		}
		verfPadded := (verfLen + 3) &^ 3
		if 20+verfPadded+4 > uint64(len(msg)) {
			return 0, nil, false
		}
		off := 20 + int(verfPadded)
		acceptStat := binary.BigEndian.Uint32(msg[off : off+4])
		if acceptStat > rpcAcceptMaxStatus {
			return 0, nil, false
		}
		return acceptStat, msg[off+4:], true
	default:
		return 0, nil, false
	}
}

// parseRPCBindDump extracts complete rpcbind v4 entries from an RPCBPROC_DUMP
// reply, reporting whether the list terminator (value_follows == 0) was reached.
func parseRPCBindDump(msg []byte) ([]rpcBindEntry, bool) {
	acceptStat, rest, ok := parseRPCReplyHeader(msg, rpcDumpXID)
	if !ok || acceptStat != rpcAcceptSuccess {
		return nil, false
	}
	valueFollows, rest, ok := readXDRUint32(rest)
	var entries []rpcBindEntry
	for ok && valueFollows == 1 && len(entries) < rpcMaxEntries {
		var prog, vers uint32
		var netid, addr, owner string
		prog, rest, ok = readXDRUint32(rest)
		if !ok {
			break
		}
		vers, rest, ok = readXDRUint32(rest)
		if !ok {
			break
		}
		netid, rest, ok = readXDRString(rest)
		if !ok {
			break
		}
		addr, rest, ok = readXDRString(rest)
		if !ok {
			break
		}
		owner, rest, ok = readXDRString(rest)
		if !ok {
			break
		}
		entries = append(entries, rpcBindEntry{
			Program: prog,
			Version: vers,
			NetID:   netid,
			Address: addr,
			Owner:   owner,
		})
		valueFollows, rest, ok = readXDRUint32(rest)
	}
	return entries, ok && valueFollows == 0
}

func readXDRUint32(b []byte) (uint32, []byte, bool) {
	if len(b) < 4 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(b[0:4]), b[4:], true
}

func readXDRString(b []byte) (string, []byte, bool) {
	rawLen, rest, ok := readXDRUint32(b)
	if !ok || rawLen > rpcMaxStringBytes {
		return "", nil, false
	}
	padded := (uint64(rawLen) + 3) &^ 3
	if padded > uint64(len(rest)) {
		return "", nil, false
	}
	return string(rest[:rawLen]), rest[padded:], true
}
