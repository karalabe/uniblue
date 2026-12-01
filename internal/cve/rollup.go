// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cve

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/karalabe/uniblue/internal/checks"
)

// ProductSummary groups CVEs for one host, product, version and confidence.
// Client-only advisories have a separate summary because they require different evidence.
type ProductSummary struct {
	// Product identifies the host, VLAN, software name, and observed version.
	Product Product `json:"product"`

	// Confidence describes the evidence for the grouped CVE matches.
	Confidence Confidence `json:"confidence"`

	// NeedsContext reports whether a match requires platform or component verification.
	NeedsContext bool `json:"needs_context,omitempty"`

	// ClientOnly reports whether the advisories concern SSH client tools on a host running sshd.
	ClientOnly bool `json:"client_only,omitempty"`

	// SSHAuthHint describes the listener's offer when an advisory names an unoffered method.
	SSHAuthHint string `json:"ssh_auth_hint,omitempty"`

	// TotalCVEs is the total number of matching CVEs in this rollup.
	TotalCVEs int `json:"total_cves"`

	// CriticalCount is the number of Critical-severity CVEs in this rollup.
	CriticalCount int `json:"critical_count"`
	// HighCount is the number of High-severity CVEs in this rollup.
	HighCount int `json:"high_count"`
	// KEVCount is the number of CISA KEV-listed CVEs in this rollup.
	KEVCount int `json:"kev_count"`

	// MaxSeverity is the highest severity observed across CVEs in this rollup.
	MaxSeverity checks.Severity `json:"max_severity"`
	// MaxCVSS is the highest CVSS base score observed across CVEs in this rollup.
	MaxCVSS float64 `json:"max_cvss"`

	// TopCVEs lists up to 3 highest-priority CVE IDs for quick `uniblue cve show` inspection.
	TopCVEs []string `json:"top_cves"`

	// MinFixedVersion is the highest matched exclusive upper bound when it exceeds
	// every matched inclusive bound and no advisory in the rollup covers that release.
	MinFixedVersion string `json:"min_fixed_version,omitempty"`

	// MaxAffectedVersion records the highest inclusive upper bound
	// (versionEndIncluding or exact vulnerable version) when it is at or above
	// any matched EndExcl bound, indicating the operator must upgrade strictly
	// past this version (> X).
	MaxAffectedVersion string `json:"max_affected_version,omitempty"`
}

// RollupMatches deterministically collapses a slice of granular CVE Matches
// into ProductSummaries sorted by urgency.
// Versioned groups retain the caller's priority order. When the version is
// unknown, KEVs and recent advisories take precedence over historical scores.
func RollupMatches(matches []Match) []ProductSummary {
	if len(matches) == 0 {
		return nil
	}

	type groupKey struct {
		hostIP     string
		label      string
		ver        string
		conf       Confidence
		clientOnly bool
	}
	type groupState struct {
		summary *ProductSummary
		matches []*Match
		maxExcl string
		maxIncl string
	}

	order := make([]groupKey, 0)
	groups := make(map[groupKey]*groupState)

	for i := range matches {
		m := &matches[i]
		k := groupKey{
			hostIP:     m.Product.HostIP,
			label:      m.Product.Label,
			ver:        m.Product.Version,
			conf:       m.Confidence,
			clientOnly: m.ClientOnly,
		}
		st, exists := groups[k]
		if !exists {
			st = &groupState{
				summary: &ProductSummary{
					Product:    m.Product,
					Confidence: m.Confidence,
					ClientOnly: m.ClientOnly,
				},
			}
			groups[k] = st
			order = append(order, k)
		}
		sum := st.summary
		st.matches = append(st.matches, m)

		sum.TotalCVEs++
		sum.NeedsContext = sum.NeedsContext || m.MatchedCPE.NeedsContext || m.ClientOnly
		if m.Record.KEV {
			sum.KEVCount++
		}
		switch m.Record.Severity {
		case checks.SeverityCritical:
			sum.CriticalCount++
		case checks.SeverityHigh:
			sum.HighCount++
		}
		if m.Record.Severity > sum.MaxSeverity {
			sum.MaxSeverity = m.Record.Severity
		}
		if m.Record.CVSS > sum.MaxCVSS {
			sum.MaxCVSS = m.Record.CVSS
		}
		if sum.SSHAuthHint == "" {
			sum.SSHAuthHint = m.sshAuthHint()
		}

		// A listener cannot establish the installed client version or account for backported fixes.
		if sum.ClientOnly || sum.Confidence == ConfidenceVersionAmbiguous || sum.Product.VersionAmbiguous {
			continue
		}
		// Track both exclusive (EndExcl) and inclusive (EndIncl / exact Version)
		// upper bounds so upgrade advice never recommends a still-vulnerable version.
		if fix := m.MatchedCPE.EndExcl; fix != "" {
			if st.maxExcl == "" || CompareVersions(fix, st.maxExcl) > 0 {
				st.maxExcl = fix
			}
		}
		incl := m.MatchedCPE.EndIncl
		if incl == "" {
			incl = m.MatchedCPE.exactVersion()
		}
		if incl != "" {
			if st.maxIncl == "" || CompareVersions(incl, st.maxIncl) > 0 {
				st.maxIncl = incl
			}
		}
	}

	out := make([]ProductSummary, 0, len(order))
	for _, k := range order {
		st := groups[k]
		if k.ver == "" {
			slices.SortFunc(st.matches, compareUnversionedAdvisories)
		}
		for _, m := range st.matches[:min(3, len(st.matches))] {
			st.summary.TopCVEs = append(st.summary.TopCVEs, m.Record.ID)
		}
		if st.maxExcl != "" && (st.maxIncl == "" || CompareVersions(st.maxExcl, st.maxIncl) > 0) {
			// Verify the common exclusive upgrade target against every bounded
			// branch across the rollup so we never recommend an affected release.
			if !slices.ContainsFunc(st.matches, func(m *Match) bool { return m.affectsRelease(st.maxExcl) }) {
				st.summary.MinFixedVersion = st.maxExcl
			}
		} else if st.maxIncl != "" {
			if !slices.ContainsFunc(st.matches, func(m *Match) bool { return m.affectsReleaseAbove(st.maxIncl) }) {
				st.summary.MaxAffectedVersion = st.maxIncl
			}
		}
		out = append(out, *st.summary)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence.rank() > out[j].Confidence.rank()
		}
		if (out[i].KEVCount > 0) != (out[j].KEVCount > 0) {
			return out[i].KEVCount > 0
		}
		if out[i].Product.WANExposed != out[j].Product.WANExposed {
			return out[i].Product.WANExposed
		}
		if out[i].MaxSeverity != out[j].MaxSeverity {
			return out[i].MaxSeverity > out[j].MaxSeverity
		}
		if out[i].MaxCVSS != out[j].MaxCVSS {
			return out[i].MaxCVSS > out[j].MaxCVSS
		}
		return out[i].TotalCVEs > out[j].TotalCVEs
	})
	return out
}

// compareUnversionedAdvisories prioritizes CISA KEVs, then newest NVD
// publication dates, then CVE year and numeric sequence so recent advisories
// surface ahead of historical ones on version-hidden products.
func compareUnversionedAdvisories(a, b *Match) int {
	if a.Record.KEV != b.Record.KEV {
		if a.Record.KEV {
			return -1
		}
		return 1
	}
	if a.Record.Published != b.Record.Published {
		return strings.Compare(b.Record.Published, a.Record.Published)
	}
	ay, an, _ := strings.Cut(strings.TrimPrefix(a.Record.ID, "CVE-"), "-")
	by, bn, _ := strings.Cut(strings.TrimPrefix(b.Record.ID, "CVE-"), "-")
	return cmp.Or(strings.Compare(by, ay), cmp.Compare(len(bn), len(an)), strings.Compare(bn, an), cmp.Compare(b.Record.CVSS, a.Record.CVSS))
}

// passwordAuth matches SSH authentication-method phrasing (such as password or
// keyboard-interactive authentication) without triggering on unrelated mentions.
var passwordAuth = regexp.MustCompile(`\bpassword(?:[ -]based)?(?: (?:or|and) keyboard-interactive)?[ -]?(?:auth(?:entication)?|login)s?\b`)

// sshAuthHint adds context from the probed SSH listener when an OpenSSH
// advisory depends on an authentication method that the listener did not offer.
// Because Match User rules can still differ, this is strictly a hint and never
// suppresses the match.
func (m Match) sshAuthHint() string {
	methods := m.Product.SSHAuthMethods
	if len(methods) == 0 || m.ClientOnly || m.MatchedCPE.Vendor != "openbsd" || m.MatchedCPE.Product != "openssh" {
		return ""
	}
	d := strings.ToLower(m.Record.Description)
	if (passwordAuth.MatchString(d) && !slices.Contains(methods, "password")) ||
		(strings.Contains(d, "keyboard-interactive") && !slices.Contains(methods, "keyboard-interactive")) {
		if m.Product.SSHAuthPort > 0 {
			return fmt.Sprintf("probed port %d offered %s only", m.Product.SSHAuthPort, strings.Join(methods, ", "))
		}
		return "probed listener offered " + strings.Join(methods, ", ") + " only"
	}
	return ""
}

// Headline formats a crisp single-line breakdown of a ProductSummary suitable
// for CLI tables and webhook alerts.
func (s ProductSummary) Headline() string {
	ver := ""
	if s.Product.Version != "" {
		ver = " " + s.Product.Version
	}
	if s.ClientOnly {
		ver += " (client tools)"
	}
	extra := ""
	if s.KEVCount > 0 {
		extra += fmt.Sprintf(", %d KEV", s.KEVCount)
	}
	if s.Product.Version == "" {
		extra += ", Verify installed version"
	}
	if s.ClientOnly {
		extra += ", Verify SSH client tools"
	} else if s.NeedsContext {
		extra += ", Verify platform applicability"
	}
	if !s.ClientOnly && (s.Confidence == ConfidenceVersionAmbiguous || s.Product.VersionAmbiguous) {
		extra += ", Verify distro backport"
	} else if s.MinFixedVersion != "" {
		extra += fmt.Sprintf(", verify >= %s", s.MinFixedVersion)
	} else if s.MaxAffectedVersion != "" {
		// When a 4-part UniFi build (e.g. 6.6.55.15189) matched a 3-part
		// inclusive bound (6.6.55), clarify the release train so the advice
		// never reads as already satisfied.
		if s.Product.Version != "" && CompareVersions(s.Product.Version, s.MaxAffectedVersion) > 0 {
			extra += fmt.Sprintf(", verify > %s.x", s.MaxAffectedVersion)
		} else {
			extra += fmt.Sprintf(", verify > %s", s.MaxAffectedVersion)
		}
	}
	if s.SSHAuthHint != "" {
		extra += ", " + s.SSHAuthHint
	}
	score := "max CVSS"
	if s.Confidence != ConfidenceExact {
		score = "highest advisory CVSS"
	}
	return fmt.Sprintf("%s%s: %d CVE(s) (%s %.1f%s)", s.Product.Label, ver, s.TotalCVEs, score, s.MaxCVSS, extra)
}
