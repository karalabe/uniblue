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
	"mime"
	"net"
	"net/http"
	"strconv"

	"golang.org/x/crypto/cryptobyte"
)

// NewIPPAttributesRequest requests the model and protocol versions of a printer.
func NewIPPAttributesRequest(ctx context.Context, ip string, port int, secure bool) (*http.Request, error) {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	var body bytes.Buffer
	body.Write([]byte{1, 1, 0, 0x0b, 0, 0, 0, 1, 1}) // IPP 1.1, Get-Printer-Attributes, request 1, operation attributes
	attr := func(tag byte, name, val string) {
		body.WriteByte(tag)
		binary.Write(&body, binary.BigEndian, uint16(len(name)))
		body.WriteString(name)
		binary.Write(&body, binary.BigEndian, uint16(len(val)))
		body.WriteString(val)
	}
	attr(0x47, "attributes-charset", "utf-8")
	attr(0x48, "attributes-natural-language", "en")
	attr(0x45, "printer-uri", "ipp://"+addr+"/ipp/print")
	attr(0x44, "requested-attributes", "printer-make-and-model")
	attr(0x44, "", "ipp-versions-supported")
	body.WriteByte(0x03)
	scheme := "http"
	if secure {
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+addr+"/ipp/print", &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ipp")
	req.Header.Set("User-Agent", "UniBlue-Checker/0.1")
	return req, nil
}

// readIPPModel requires a complete application/ipp response of at most 8 KiB.
func readIPPModel(ctx context.Context, client *http.Client, ip string, secure bool) string {
	req, err := NewIPPAttributesRequest(ctx, ip, 631, secure)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || media != "application/ipp" {
		return ""
	}
	const limit = 8192
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if _, ok := IPPSuccessStatus(raw); !ok || err != nil || len(raw) > limit {
		return ""
	}
	return ippPrinterModel(raw[8:])
}

// IPPSuccessStatus checks the version, status and request ID of a Get-Printer-Attributes reply.
func IPPSuccessStatus(raw []byte) (uint16, bool) {
	if len(raw) < 8 || (raw[0] != 1 && raw[0] != 2) || binary.BigEndian.Uint32(raw[4:8]) != 1 {
		return 0, false
	}
	status := binary.BigEndian.Uint16(raw[2:4])
	return status, status <= 2
}

// ippPrinterModel returns the printer group's make-and-model text only when the
// attribute section ends with the IPP end-of-attributes tag.
func ippPrinterModel(attrs cryptobyte.String) string {
	var group, tag byte
	var model string
	for attrs.ReadUint8(&tag) {
		if tag == 0x03 {
			return model
		}
		if tag < 0x10 {
			group = tag
			continue
		}
		var name, value cryptobyte.String
		if !attrs.ReadUint16LengthPrefixed(&name) || !attrs.ReadUint16LengthPrefixed(&value) {
			return ""
		}
		if group != 0x04 || string(name) != "printer-make-and-model" {
			continue
		}
		switch tag {
		case 0x35: // text with language
			var lang, text cryptobyte.String
			if !value.ReadUint16LengthPrefixed(&lang) || lang.Empty() || !value.ReadUint16LengthPrefixed(&text) || !value.Empty() {
				return ""
			}
			model = sanitizeBanner(string(text))
		case 0x41: // text without language
			model = sanitizeBanner(string(value))
		}
	}
	return ""
}
