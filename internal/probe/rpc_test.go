// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/karalabe/uniblue/internal/unifi"
)

func encodeRPCRecord(payload []byte, fragSize int) []byte {
	if fragSize <= 0 || fragSize >= len(payload) {
		var out bytes.Buffer
		_ = binary.Write(&out, binary.BigEndian, rpcRecordLastFragment|uint32(len(payload)))
		out.Write(payload)
		return out.Bytes()
	}
	var out bytes.Buffer
	for off := 0; off < len(payload); off += fragSize {
		end := min(off+fragSize, len(payload))
		hdr := uint32(end - off)
		if end == len(payload) {
			hdr |= rpcRecordLastFragment
		}
		_ = binary.Write(&out, binary.BigEndian, hdr)
		out.Write(payload[off:end])
	}
	return out.Bytes()
}

func appendXDRString(buf *bytes.Buffer, s string) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(s)))
	buf.WriteString(s)
	for rem := len(s) % 4; rem != 0 && rem < 4; rem++ {
		buf.WriteByte(0)
	}
}

func buildRPCCallReply(low, high uint32) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, rpcCallXID)
	_ = binary.Write(&buf, binary.BigEndian, rpcMsgReply)
	_ = binary.Write(&buf, binary.BigEndian, rpcReplyAccepted)
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // AUTH_NONE flavor
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // AUTH_NONE len
	_ = binary.Write(&buf, binary.BigEndian, rpcAcceptProgMism)
	_ = binary.Write(&buf, binary.BigEndian, low)
	_ = binary.Write(&buf, binary.BigEndian, high)
	return buf.Bytes()
}

func buildRPCDumpReply(entries []rpcBindEntry) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, rpcDumpXID)
	_ = binary.Write(&buf, binary.BigEndian, rpcMsgReply)
	_ = binary.Write(&buf, binary.BigEndian, rpcReplyAccepted)
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // AUTH_NONE flavor
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // AUTH_NONE len
	_ = binary.Write(&buf, binary.BigEndian, rpcAcceptSuccess)
	for _, e := range entries {
		_ = binary.Write(&buf, binary.BigEndian, uint32(1)) // value_follows
		_ = binary.Write(&buf, binary.BigEndian, e.Program)
		_ = binary.Write(&buf, binary.BigEndian, e.Version)
		appendXDRString(&buf, e.NetID)
		appendXDRString(&buf, e.Address)
		appendXDRString(&buf, e.Owner)
	}
	_ = binary.Write(&buf, binary.BigEndian, uint32(0)) // end of list
	return buf.Bytes()
}

func TestParseRPCBindDumpTruncatedAndMalformed(t *testing.T) {
	want := []rpcBindEntry{
		{Program: 100000, Version: 4, NetID: "tcp", Address: "0.0.0.0.0.111", Owner: "superuser"},
		{Program: 100003, Version: 4, NetID: "tcp6", Address: "::.8.1", Owner: "root"},
	}
	full := buildRPCDumpReply(want)

	got, complete := parseRPCBindDump(full)
	if !complete || len(got) != len(want) {
		t.Fatalf("parsed (%d, complete=%v), want (%d, true): %+v", len(got), complete, len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	// Truncating at every single byte offset (including mid-ownerLen and mid-owner,
	// where Nerva's linuxrpc panicked with slice bounds out of range [12:4] / [4:0])
	// must never panic, must mark incomplete, and must only return complete entries.
	for cut := range len(full) {
		partial, done := parseRPCBindDump(full[:cut])
		if done {
			t.Fatalf("cut=%d unexpectedly marked complete", cut)
		}
		if len(partial) > len(want) {
			t.Fatalf("cut=%d returned %d entries, want <= %d", cut, len(partial), len(want))
		}
		for i := range partial {
			if partial[i] != want[i] {
				t.Fatalf("cut=%d entry[%d] = %+v, want %+v", cut, i, partial[i], want[i])
			}
		}
	}

	// Adversarial uint32 length overflow in string fields must be rejected cleanly.
	var evil bytes.Buffer
	_ = binary.Write(&evil, binary.BigEndian, rpcDumpXID)
	_ = binary.Write(&evil, binary.BigEndian, rpcMsgReply)
	_ = binary.Write(&evil, binary.BigEndian, rpcReplyAccepted)
	_ = binary.Write(&evil, binary.BigEndian, uint32(0))
	_ = binary.Write(&evil, binary.BigEndian, uint32(0))
	_ = binary.Write(&evil, binary.BigEndian, rpcAcceptSuccess)
	_ = binary.Write(&evil, binary.BigEndian, uint32(1))
	_ = binary.Write(&evil, binary.BigEndian, uint32(100000))
	_ = binary.Write(&evil, binary.BigEndian, uint32(4))
	_ = binary.Write(&evil, binary.BigEndian, uint32(0xffffffff))
	if entries, done := parseRPCBindDump(evil.Bytes()); done || len(entries) != 0 {
		t.Fatalf("overflow payload yielded (%+v, %v), want empty/false", entries, done)
	}
}

func TestProbeRPCBindConn(t *testing.T) {
	entries := []rpcBindEntry{
		{Program: 100000, Version: 4, NetID: "tcp", Address: "0.0.0.0.0.111", Owner: "superuser"},
		{Program: 100003, Version: 3, NetID: "tcp", Address: "0.0.0.0.8.1", Owner: "superuser"},
	}

	t.Run("multi-fragment v4 dump with leading empty fragment", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(c2, buf); err != nil {
				return
			}
			// RFC 5531 allows a zero-length non-final fragment ahead of the payload.
			var callWire bytes.Buffer
			_ = binary.Write(&callWire, binary.BigEndian, uint32(0))
			callWire.Write(encodeRPCRecord(buildRPCCallReply(2, 4), 0))
			_, _ = c2.Write(callWire.Bytes())
			if _, err := io.ReadFull(c2, buf); err != nil {
				return
			}
			_, _ = c2.Write(encodeRPCRecord(buildRPCDumpReply(entries), 24))
		}()

		banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second))
		if !ok || banner != "rpcbind v2-v4 (2 registered)" {
			t.Fatalf("got (%q, %v), want (%q, true)", banner, ok, "rpcbind v2-v4 (2 registered)")
		}
	})

	t.Run("truncated dump keeps detection and marks partial count", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(c2, buf); err != nil {
				return
			}
			_, _ = c2.Write(encodeRPCRecord(buildRPCCallReply(2, 4), 0))
			if _, err := io.ReadFull(c2, buf); err != nil {
				return
			}
			raw := encodeRPCRecord(buildRPCDumpReply(entries), 0)
			_, _ = c2.Write(raw[:len(raw)-14])
		}()

		banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second))
		if !ok || banner != "rpcbind v2-v4 (1+ registered)" {
			t.Fatalf("got (%q, %v), want (%q, true)", banner, ok, "rpcbind v2-v4 (1+ registered)")
		}
	})

	t.Run("v2 portmapper skips v4 dump", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		unexpectedWrite := make(chan int, 1)
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(c2, buf); err != nil {
				unexpectedWrite <- -1
				return
			}
			_, _ = c2.Write(encodeRPCRecord(buildRPCCallReply(2, 2), 0))
			_ = c2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, _ := c2.Read(buf)
			unexpectedWrite <- n
		}()

		banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second))
		if !ok || banner != "rpcbind v2" {
			t.Fatalf("got (%q, %v), want (%q, true)", banner, ok, "rpcbind v2")
		}
		_ = c1.Close()
		if n := <-unexpectedWrite; n != 0 {
			t.Fatalf("v2-only portmapper received %d unexpected bytes after call reply", n)
		}
	})

	t.Run("incomplete first reply is rejected", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(c2, buf); err != nil {
				return
			}
			// Truncate before the low/high version words of PROG_MISMATCH.
			raw := encodeRPCRecord(buildRPCCallReply(2, 4), 0)
			_, _ = c2.Write(raw[:len(raw)-8])
		}()

		if banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second)); ok || banner != "" {
			t.Fatalf("truncated call reply got (%q, %v), want (\"\", false)", banner, ok)
		}
	})

	t.Run("PROG_UNAVAIL reports generic ONC-RPC without dumping", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(c2, buf); err != nil {
				return
			}
			var rep bytes.Buffer
			_ = binary.Write(&rep, binary.BigEndian, rpcCallXID)
			_ = binary.Write(&rep, binary.BigEndian, rpcMsgReply)
			_ = binary.Write(&rep, binary.BigEndian, rpcReplyAccepted)
			_ = binary.Write(&rep, binary.BigEndian, uint32(0))
			_ = binary.Write(&rep, binary.BigEndian, uint32(0))
			_ = binary.Write(&rep, binary.BigEndian, uint32(1)) // PROG_UNAVAIL
			_, _ = c2.Write(encodeRPCRecord(rep.Bytes(), 0))
		}()

		banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second))
		if !ok || banner != "ONC-RPC" {
			t.Fatalf("got (%q, %v), want (%q, true)", banner, ok, "ONC-RPC")
		}
	})

	t.Run("non-RPC HTTP banner fails fast", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			_, _ = io.ReadFull(c2, buf)
			_, _ = c2.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		}()

		start := time.Now()
		banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second))
		if ok || banner != "" {
			t.Fatalf("got (%q, %v), want (\"\", false)", banner, ok)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("non-RPC banner took %v, expected immediate rejection", elapsed)
		}
	})

	t.Run("MSG_DENIED reports generic ONC-RPC without dumping", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		unexpectedWrite := make(chan int, 1)
		go func() {
			defer c2.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(c2, buf); err != nil {
				unexpectedWrite <- -1
				return
			}
			var rep bytes.Buffer
			_ = binary.Write(&rep, binary.BigEndian, rpcCallXID)
			_ = binary.Write(&rep, binary.BigEndian, rpcMsgReply)
			_ = binary.Write(&rep, binary.BigEndian, rpcReplyDenied)
			_ = binary.Write(&rep, binary.BigEndian, uint32(1)) // AUTH_ERROR
			_, _ = c2.Write(encodeRPCRecord(rep.Bytes(), 0))
			_ = c2.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, _ := c2.Read(buf)
			unexpectedWrite <- n
		}()

		banner, ok := probeRPCBindConn(c1, time.Now().Add(2*time.Second))
		if !ok || banner != "ONC-RPC" {
			t.Fatalf("got (%q, %v), want (%q, true)", banner, ok, "ONC-RPC")
		}
		_ = c1.Close()
		if n := <-unexpectedWrite; n != 0 {
			t.Fatalf("MSG_DENIED peer received %d unexpected bytes after call reply", n)
		}
	})

	t.Run("record framing caps empty fragment flood and oversized second fragment", func(t *testing.T) {
		var flood bytes.Buffer
		for range rpcMaxFragments + 2 {
			_ = binary.Write(&flood, binary.BigEndian, uint32(0))
		}
		if _, complete, err := readRPCRecord(&flood, rpcCallReplyMaxBytes, false); err == nil || complete {
			t.Fatalf("empty fragment flood succeeded: complete=%v err=%v", complete, err)
		}

		var twoFrag bytes.Buffer
		_ = binary.Write(&twoFrag, binary.BigEndian, uint32(4))
		twoFrag.Write([]byte{1, 2, 3, 4})
		_ = binary.Write(&twoFrag, binary.BigEndian, rpcRecordLastFragment|uint32(rpcCallReplyMaxBytes))
		if _, complete, err := readRPCRecord(&twoFrag, rpcCallReplyMaxBytes, false); err == nil || complete {
			t.Fatalf("oversized second fragment succeeded in strict mode: complete=%v err=%v", complete, err)
		}
	})
}

func TestProbeRPCBindListenerAndCancel(t *testing.T) {
	t.Run("live listener", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		entries := []rpcBindEntry{
			{Program: 100000, Version: 4, NetID: "tcp", Address: "0.0.0.0.0.111", Owner: "superuser"},
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, len(rpcCallPacket))
			if _, err := io.ReadFull(conn, buf); err != nil {
				return
			}
			_, _ = conn.Write(encodeRPCRecord(buildRPCCallReply(2, 4), 0))
			if _, err := io.ReadFull(conn, buf); err != nil {
				return
			}
			_, _ = conn.Write(encodeRPCRecord(buildRPCDumpReply(entries), 16))
		}()

		addr := ln.Addr().(*net.TCPAddr)
		svc, ok := probeRPCBind(context.Background(), "127.0.0.1", addr.Port, 2*time.Second)
		if !ok {
			t.Fatal("probeRPCBind returned ok=false, want true")
		}
		if svc.Protocol != "rpc" || svc.Transport != "tcp" || svc.Port != addr.Port || svc.State != ServiceStateObservedProtocol {
			t.Fatalf("unexpected service: %+v", svc)
		}
		if svc.Banner != "rpcbind v2-v4 (1 registered)" {
			t.Fatalf("banner = %q, want %q", svc.Banner, "rpcbind v2-v4 (1 registered)")
		}
	})

	t.Run("context cancel unblocks silent peer", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()

		received := make(chan struct{})
		done := make(chan struct{})
		defer close(done)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			buf := make([]byte, len(rpcCallPacket))
			_, _ = io.ReadFull(conn, buf)
			close(received)
			<-done
		}()

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-received
			cancel()
		}()

		start := time.Now()
		addr := ln.Addr().(*net.TCPAddr)
		if _, ok := probeRPCBind(ctx, "127.0.0.1", addr.Port, 5*time.Second); ok {
			t.Fatal("expected canceled silent peer to fail")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("canceled RPC probe took %v, expected immediate exit", elapsed)
		}
	})
}

func TestEnrichWithNervaRPCBindDispatch(t *testing.T) {
	origPort := rpcBindPort
	t.Cleanup(func() { rpcBindPort = origPort })

	t.Run("rpcbind identified and opt-out respected", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		rpcBindPort = port

		entries := []rpcBindEntry{
			{Program: 100000, Version: 4, NetID: "tcp", Address: "0.0.0.0.0.111", Owner: "superuser"},
		}
		var conns atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				conns.Add(1)
				go func(c net.Conn) {
					defer c.Close()
					buf := make([]byte, len(rpcCallPacket))
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					_, _ = c.Write(encodeRPCRecord(buildRPCCallReply(2, 4), 0))
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					_, _ = c.Write(encodeRPCRecord(buildRPCDumpReply(entries), 16))
				}(conn)
			}
		}()

		fp := NewFingerprinter([]int{port}, 2, 2*time.Second, nil)
		profiles := []HostProfile{{
			Client:    unifi.Client{MAC: "aa:bb:cc:dd:ee:11", IP: "127.0.0.1", Name: "nas"},
			OpenPorts: []int{port},
			HTTP:      map[int]HTTPBanner{},
		}}
		fp.enrichWithNerva(context.Background(), profiles)
		if len(profiles[0].Services) != 1 {
			t.Fatalf("services = %+v, want 1 rpc service", profiles[0].Services)
		}
		got := profiles[0].Services[0]
		if got.Protocol != "rpc" || got.Port != port || got.Banner != "rpcbind v2-v4 (1 registered)" {
			t.Fatalf("unexpected rpc service: %+v", got)
		}

		// With skip-active-probe on tcp/<port>, enrichWithNerva must not connect at all.
		before := conns.Load()
		optOutProfiles := []HostProfile{{
			Client:       unifi.Client{MAC: "aa:bb:cc:dd:ee:11", IP: "127.0.0.1", Name: "nas"},
			OpenPorts:    []int{port},
			ProbeOptOuts: []ProbeOptOut{{Transport: "tcp", Port: port, Mode: ProbeOptOutSkipActiveProbe}},
			HTTP:         map[int]HTTPBanner{},
		}}
		fp.enrichWithNerva(context.Background(), optOutProfiles)
		if conns.Load() != before {
			t.Fatalf("skip-active-probe still dialed port %d (%d -> %d)", port, before, conns.Load())
		}
	})

	t.Run("non-RPC listener on rpcBindPort falls back to banner classifier", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		rpcBindPort = port

		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
				}(conn)
			}
		}()

		fp := NewFingerprinter([]int{port}, 2, 2*time.Second, nil)
		profiles := []HostProfile{{
			Client:    unifi.Client{MAC: "aa:bb:cc:dd:ee:12", IP: "127.0.0.1", Name: "ssh-box"},
			OpenPorts: []int{port},
			HTTP:      map[int]HTTPBanner{},
		}}
		fp.enrichWithNerva(context.Background(), profiles)
		if len(profiles[0].Services) != 1 || profiles[0].Services[0].Protocol != "ssh" {
			t.Fatalf("expected SSH fallback on non-RPC rpcBindPort, got %+v", profiles[0].Services)
		}
	})
}
