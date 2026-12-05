// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package unifi

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/net/idna"

	"github.com/karalabe/uniblue/internal/statefile"
)

// ControllerTrustError wraps a local console's failed certificate, trust record, or pin
// check, which retrying cannot fix, so callers distinguish it from a network outage.
type ControllerTrustError struct{ error }

// Unwrap returns the certificate, filesystem, or pin mismatch error.
func (e *ControllerTrustError) Unwrap() error { return e.error }

// verifyConsoleTrust checks a local console against the trust record at path and
// creates the record on first use. A chain that verifies for host records "ca", so
// later connections must verify the same way. Without a CA file, a name mismatch or
// a chain that does not verify against system roots also permits pinning after Go
// checks the leaf certificate. With a CA file, an expired or not-yet-valid
// self-signed certificate must appear in the file itself.
func verifyConsoleTrust(path, host string, state tls.ConnectionState, roots *x509.CertPool) error {
	leaf := state.PeerCertificates[0]
	// DNS certificate names use ASCII, while a configured console name may use Unicode
	if ascii, err := idna.Lookup.ToASCII(host); err == nil {
		host = ascii
	}
	nameErr := leaf.VerifyHostname(host)
	if roots != nil && nameErr != nil {
		return nameErr
	}
	key := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	digest := fmt.Sprintf("%x\n", key)
	options := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
	for _, issuer := range state.PeerCertificates[1:] {
		options.Intermediates.AddCert(issuer)
	}
	_, err := leaf.Verify(options)
	first := digest
	if err == nil && nameErr == nil {
		first = "ca\n"
	} else if err != nil {
		selfSigned := bytes.Equal(leaf.RawIssuer, leaf.RawSubject) &&
			leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
		if roots == nil {
			// A leaf-only pool applies Go's certificate checks before pinning the key
			options.Roots = x509.NewCertPool()
			options.Roots.AddCert(leaf)
		} else {
			if !selfSigned {
				return err
			}
			// Adding the leaf to a copy preserves equality only if the CA file contains it
			withLeaf := roots.Clone()
			withLeaf.AddCert(leaf)
			if !roots.Equal(withLeaf) {
				return err
			}
		}
		if selfSigned {
			options.CurrentTime = leaf.NotBefore
		}
		if _, err := leaf.Verify(options); err != nil {
			return err
		}
	}
	var record []byte
	if err = os.MkdirAll(filepath.Dir(path), 0700); err == nil {
		record, err = statefile.ReadOrCreate(path, first, int64(len(digest)+1), false)
	}
	if err != nil {
		if statefile.IsUnsafeRecord(err) {
			return err
		}
		return fmt.Errorf("create controller trust record %s: %w; make its directory writable or set state.path", path, err)
	}
	if string(record) != digest && string(record) != first {
		return fmt.Errorf("controller public key SHA-256 %x does not match the trust record in %q; verify the key before removing this file to trust it again", key, path)
	}
	return nil
}
