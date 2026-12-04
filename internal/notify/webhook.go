// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package notify delivers concise, low-noise security alerts to a configured
// HTTP webhook in JSON, Discord, Slack, or ntfy format.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/karalabe/uniblue/internal/checks"
	"github.com/karalabe/uniblue/internal/config"
	"github.com/karalabe/uniblue/internal/risk"
)

const (
	// maxDiscordBodyBytes stays safely below Discord's 2000-character message limit.
	maxDiscordBodyBytes = 1900

	// maxNtfyBodyBytes stays safely below ntfy's default 4096-byte message limit.
	maxNtfyBodyBytes = 3900
)

// HTTPStatusError is returned when a webhook endpoint responds with a non-2xx
// HTTP status code.
type HTTPStatusError struct {
	// StatusCode is the non-2xx HTTP status code returned by the webhook endpoint.
	StatusCode int
	// Redirect reports that the response was a 3xx redirect, which delivery refuses to follow.
	Redirect bool
}

// Error formats the HTTP status failure, noting when a redirect was rejected.
func (e *HTTPStatusError) Error() string {
	if e.Redirect {
		return fmt.Sprintf("webhook returned redirect HTTP %d (redirects are disabled)", e.StatusCode)
	}
	return fmt.Sprintf("webhook returned HTTP %d", e.StatusCode)
}

// Permanent reports whether retrying cannot succeed, since the receiver redirected the
// delivery or rejected the payload as malformed or oversized (400, 413, 414, 415, 422).
// Auth and routing errors (401, 403, 404) stay retryable, so a proxy restart, clock
// skew, or secret rotation does not drop alerts at once.
func (e *HTTPStatusError) Permanent() bool {
	if e.Redirect {
		return true
	}
	switch e.StatusCode {
	case http.StatusBadRequest,
		http.StatusRequestEntityTooLarge,
		http.StatusRequestURITooLong,
		http.StatusUnsupportedMediaType,
		http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

// TransientClientError reports whether the HTTP status is a non-permanent 4xx
// response other than 408 Request Timeout and 429 Too Many Requests (such as
// 401, 403, or 404), which should be retried briefly before dropping.
func (e *HTTPStatusError) TransientClientError() bool {
	return e.StatusCode >= 400 && e.StatusCode < 500 &&
		!e.Permanent() &&
		e.StatusCode != http.StatusRequestTimeout &&
		e.StatusCode != http.StatusTooManyRequests
}

// Notifier formats and delivers change-driven alerts from a risk.Diff.
type Notifier struct {
	// webhookURL is the target HTTP(S) endpoint; empty disables delivery.
	webhookURL string

	// signingKey holds the optional HMAC-SHA256 key for Standard Webhooks signing.
	signingKey []byte

	// format chooses the outgoing payload layout ("json", "discord", "slack", "ntfy").
	format string

	// minSeverity suppresses findings below this threshold.
	minSeverity checks.Severity

	// httpClient bounds outbound webhook delivery time.
	httpClient *http.Client

	// nowFn optionally overrides time.Now in tests.
	nowFn func() time.Time
}

// webhookTransport returns redirects to the sender unfollowed. Following a 301,
// 302 or 303 turns the POST into a body-less GET that can report success without
// the alert, and following a 307 or 308 resends the alert to a URL the operator
// did not configure.
type webhookTransport struct{}

// RoundTrip drops Location from a redirect, so http.Client returns the response
// instead of following it or failing to parse a malformed target.
func (webhookTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err == nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		resp.Header.Del("Location")
	}
	return resp, err
}

// New creates a Notifier from NotifyConfig. If WebhookURL is empty, SendWithID is a safe no-op.
func New(cfg config.NotifyConfig) (*Notifier, error) {
	minSev, err := checks.ParseSeverity(cfg.MinSeverity)
	if err != nil {
		return nil, fmt.Errorf("notify min_severity: %w", err)
	}
	signingKey, err := parseWebhookSecret(cfg.WebhookSecret)
	if err != nil {
		return nil, err
	}
	return &Notifier{
		webhookURL:  strings.TrimSpace(cfg.WebhookURL),
		signingKey:  signingKey,
		format:      strings.ToLower(strings.TrimSpace(cfg.Format)),
		minSeverity: minSev,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: webhookTransport{},
		},
	}, nil
}

// NewWebhookID generates a unique Standard Webhooks message identifier that
// callers can preserve across retry attempts for receiver-side deduplication.
func NewWebhookID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return "msg_" + hex.EncodeToString(buf[:])
	}
	return "msg_" + strconv.FormatInt(time.Now().UnixNano(), 16)
}

// parseWebhookSecret decodes either a Standard Webhooks whsec_<base64> secret
// or a raw shared secret string without leaking the secret value on error.
func parseWebhookSecret(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if strings.HasPrefix(s, "whsec_") {
		encoded := strings.TrimPrefix(s, "whsec_")
		if encoded == "" {
			return nil, errors.New("notify webhook_secret: empty whsec_ base64 payload")
		}
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) == 0 {
			return nil, errors.New("notify webhook_secret: invalid whsec_ standard base64 payload (check padding)")
		}
		return key, nil
	}
	return []byte(s), nil
}

// signStandardWebhook computes the Standard Webhooks v1 HMAC-SHA256 signature
// header value over "<id>.<timestamp>.<body>".
func signStandardWebhook(key []byte, id, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(id))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// WebhookPayload is the versioned JSON envelope delivered when format == "json".
type WebhookPayload struct {
	// Version identifies the webhook payload schema version.
	Version int `json:"version"`

	// ID is a unique, retry-stable delivery identifier matching the webhook-id header.
	ID string `json:"id"`

	// Timestamp records when this delivery attempt was generated (UTC).
	Timestamp time.Time `json:"timestamp"`

	// Site is the UniFi site name where the alert originated.
	Site string `json:"site"`

	// Summary is a concise human-readable digest of the alert items.
	Summary string `json:"summary"`

	// Diff carries the structured findings, CVEs, devices, forwards, and security events.
	Diff risk.Diff `json:"diff"`
}

// SplitCVEs bounds each delivery to 150 CVE alerts, about 40 KB of JSON, which stays
// well below common 1 MB proxy body limits. Other changes ride in the first batch.
func SplitCVEs(diff risk.Diff) []risk.Diff {
	const limit = 150
	if len(diff.NewCVEs) <= limit {
		return []risk.Diff{diff}
	}
	var batches []risk.Diff
	for chunk := range slices.Chunk(diff.NewCVEs, limit) {
		diff.NewCVEs = chunk
		batches = append(batches, diff)
		diff = risk.Diff{}
	}
	return batches
}

// SendWithID delivers an alert for diff using a caller-supplied message id
// (generating one if empty) so retry loops can reuse the same webhook-id while
// signing each attempt with a fresh webhook-timestamp.
func (n *Notifier) SendWithID(ctx context.Context, id, site string, diff risk.Diff) error {
	if n.webhookURL == "" || !diff.HasAlerts(n.minSeverity) {
		return nil
	}

	// Filter findings down to those meeting minSeverity so noisy low-priority
	// items never clutter the alert payload.
	filtered := filterDiff(diff, n.minSeverity)

	msgID := strings.TrimSpace(id)
	if msgID == "" {
		msgID = NewWebhookID()
	}
	now := time.Now().UTC()
	if n.nowFn != nil {
		now = n.nowFn().UTC()
	}

	var (
		body        []byte
		contentType string
		headers     = map[string]string{}
		err         error
	)

	switch n.format {
	case "discord":
		body, err = json.Marshal(map[string]any{
			"content": truncate(formatSummary(site, filtered, escapeDiscord), maxDiscordBodyBytes),
			// Disable server-side mention parsing in addition to escaping untrusted text.
			"allowed_mentions": map[string]any{
				"parse": []string{},
			},
		})
		contentType = "application/json; charset=utf-8"
	case "slack":
		body, err = json.Marshal(map[string]string{
			"text": formatSummary(site, filtered, escapeSlack),
		})
		contentType = "application/json; charset=utf-8"
	case "ntfy":
		body = []byte(truncate(formatSummary(site, filtered, nil), maxNtfyBodyBytes))
		contentType = "text/plain; charset=utf-8"
		headers["Title"] = fmt.Sprintf("UniBlue Alert (%s)", site)
		headers["Priority"] = ntfyPriority(filtered)
	default: // "json"
		body, err = json.Marshal(WebhookPayload{
			Version:   1,
			ID:        msgID,
			Timestamp: now,
			Site:      site,
			Summary:   formatSummary(site, filtered, nil),
			Diff:      filtered,
		})
		contentType = "application/json; charset=utf-8"
	}
	if err != nil {
		return fmt.Errorf("marshal notification: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build webhook request: %w", sanitizeTransportError(n.webhookURL, err))
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "UniBlue/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if len(n.signingKey) > 0 {
		ts := strconv.FormatInt(now.Unix(), 10)
		req.Header.Set("webhook-id", msgID)
		req.Header.Set("webhook-timestamp", ts)
		req.Header.Set("webhook-signature", signStandardWebhook(n.signingKey, msgID, ts, body))
	}

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("send webhook: %w", sanitizeTransportError(n.webhookURL, err))
	}
	defer resp.Body.Close()
	// Drain up to 4 KiB so the transport can reuse the connection without reading unbounded responses.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return &HTTPStatusError{StatusCode: resp.StatusCode, Redirect: true}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &HTTPStatusError{StatusCode: resp.StatusCode}
	}
	return nil
}

// sanitizeWebhookTarget returns only scheme://host (omitting path, query,
// fragment, and userinfo) so embedded webhook tokens and topics are never logged.
func sanitizeWebhookTarget(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "<redacted-url>"
	}
	if u.Scheme != "" {
		return u.Scheme + "://" + u.Host
	}
	return u.Host
}

// sanitizeTransportError unwraps *url.Error values and replaces the full
// webhook URL with scheme://host so embedded secrets are never leaked into logs.
func sanitizeTransportError(fallbackURL string, err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		target := sanitizeWebhookTarget(uerr.URL)
		if target == "<redacted-url>" {
			target = sanitizeWebhookTarget(fallbackURL)
		}
		op := uerr.Op
		if op == "" {
			op = "request"
		}
		return fmt.Errorf("%s %s: %w", op, target, uerr.Err)
	}
	return err
}

// escapeDiscord neutralizes mentions (@everyone, @here, <@id>) and markdown
// constructs (such as masked links) in untrusted text before embedding it in a
// Discord webhook payload.
func escapeDiscord(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		// Insert a zero-width space after "@" to break @everyone/@here/user mention triggers.
		"@", "@\u200b",
		"[", "\\[",
		"]", "\\]",
		"(", "\\(",
		")", "\\)",
		"<", "\\<",
		">", "\\>",
		"`", "\\`",
		"*", "\\*",
		"_", "\\_",
		"~", "\\~",
		"|", "\\|",
		"\r", " ",
		"\n", " ",
	)
	return r.Replace(s)
}

// escapeSlack neutralizes Slack mrkdwn sequences (<!channel>, <!here>, <@user>,
// <url|label> masked links) and bare @ mentions in untrusted text.
func escapeSlack(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		// Insert a zero-width space after "@" to break bare @ mention triggers.
		"@", "@\u200b",
		"\r", " ",
		"\n", " ",
	)
	return r.Replace(s)
}

// filterDiff returns a copy of diff containing only actionable alert items at
// or above minSev (omitting resolved keys that are not push alert triggers).
// NewTrustedClients, NewPortForwards, and CISA KEV CVEs are always included
// regardless of minSev because they indicate high-signal topology or active-exploit changes.
func filterDiff(d risk.Diff, minSev checks.Severity) risk.Diff {
	out := risk.Diff{
		NewTrustedClients: d.NewTrustedClients,
		NewPortForwards:   d.NewPortForwards,
	}
	for _, a := range d.NewActions {
		if a.Severity >= minSev {
			out.NewActions = append(out.NewActions, a)
		}
	}
	for _, a := range d.EscalatedActions {
		if a.Severity >= minSev {
			out.EscalatedActions = append(out.EscalatedActions, a)
		}
	}
	for _, f := range d.NewFindings {
		if f.EffectiveSeverity >= minSev {
			out.NewFindings = append(out.NewFindings, f)
		}
	}
	for _, f := range d.EscalatedFindings {
		if f.EffectiveSeverity >= minSev {
			out.EscalatedFindings = append(out.EscalatedFindings, f)
		}
	}
	for _, c := range d.NewCVEs {
		if c.KEV || c.Severity >= minSev {
			out.NewCVEs = append(out.NewCVEs, c)
		}
	}
	for _, ev := range d.Events {
		if ev.Severity >= minSev {
			out.Events = append(out.Events, ev)
		}
	}
	return out
}

// formatSummary renders a compact, readable alert digest suitable for chat
// webhooks and push notifications. When escape is non-nil, dynamic fields are
// escaped before interpolation.
func formatSummary(site string, d risk.Diff, escape func(string) string) string {
	esc := func(s string) string {
		if escape != nil {
			return escape(s)
		}
		return s
	}

	var b strings.Builder
	fmt.Fprintf(&b, "UniBlue alert on site %q:\n", esc(site))

	writeAction := func(kind string, a risk.ActionAlert) {
		fmt.Fprintf(&b, "- [%s %s ACTION] %s", kind, strings.ToUpper(risk.ActionPriorityLabel(a.Priority)), esc(a.Title))
		if kind == "ESCALATED" {
			fmt.Fprintf(&b, " (was %s)", risk.ActionPriorityLabel(a.Previous))
		}
		var details []string
		if len(a.Benefits) > 0 {
			details = append(details, "protects "+esc(strings.Join(a.Benefits, ", ")))
		}
		if a.Reason != "" {
			details = append(details, esc(a.Reason))
		}
		if len(details) > 0 {
			b.WriteString(": " + strings.Join(details, "; "))
		}
		b.WriteByte('\n')
	}
	for _, a := range d.NewActions {
		writeAction("NEW", a)
	}
	for _, a := range d.EscalatedActions {
		writeAction("ESCALATED", a)
	}
	for _, f := range d.NewFindings {
		fmt.Fprintf(&b, "- [NEW %s] %s on %s (%s): %s\n",
			strings.ToUpper(f.EffectiveSeverity.String()), esc(f.Title), esc(f.Client.DisplayName()), esc(f.Client.PrimaryIP()), esc(f.Evidence))
	}
	for _, f := range d.EscalatedFindings {
		reasons := make([]string, len(f.RiskReasons))
		for i, r := range f.RiskReasons {
			reasons[i] = esc(r)
		}
		fmt.Fprintf(&b, "- [ESCALATED %s] %s on %s (%s): %s\n",
			strings.ToUpper(f.EffectiveSeverity.String()), esc(f.Title), esc(f.Client.DisplayName()), esc(f.Client.PrimaryIP()), strings.Join(reasons, "; "))
	}
	for _, c := range d.NewCVEs {
		kevTag := ""
		if c.KEV {
			kevTag = " KEV"
		}
		fixTag := ""
		if c.MinFixedVersion != "" {
			fixTag = ", fix >= " + esc(c.MinFixedVersion)
		}
		ver := strings.TrimSpace(esc(c.Product) + " " + esc(c.Version))
		fmt.Fprintf(&b, "- [NEW CVE %s%s] %s on %s (%s): %s (CVSS %.1f%s)\n",
			strings.ToUpper(c.Severity.String()), kevTag, esc(c.CVEID), esc(c.HostName), esc(c.HostIP), ver, c.CVSS, fixTag)
	}
	for _, cl := range d.NewTrustedClients {
		fmt.Fprintf(&b, "- [NEW TRUSTED DEVICE] %s (%s / %s) joined %s\n",
			esc(cl.DisplayName()), esc(cl.PrimaryIP()), esc(cl.MAC), esc(cl.NetworkName))
	}
	for _, pf := range d.NewPortForwards {
		fmt.Fprintf(&b, "- [NEW PORT FORWARD] %s: %s WAN:%s -> %s:%s\n",
			esc(pf.Name), esc(pf.Proto), esc(pf.DstPort), esc(pf.FwdIP), esc(pf.FwdPort))
	}
	for _, ev := range d.Events {
		fmt.Fprintf(&b, "- [%s %s] %s\n",
			strings.ToUpper(ev.Severity.String()), strings.ToUpper(esc(ev.Type)), esc(ev.Summary))
	}
	return strings.TrimSpace(b.String())
}

// ntfyPriority maps the highest severity item in the diff to an ntfy priority
// level ("default", "high", or "urgent").
func ntfyPriority(d risk.Diff) string {
	highest := checks.SeverityMedium
	for _, a := range d.NewActions {
		highest = max(highest, a.Severity)
	}
	for _, a := range d.EscalatedActions {
		highest = max(highest, a.Severity)
	}
	for _, f := range append(append([]checks.Finding(nil), d.NewFindings...), d.EscalatedFindings...) {
		if f.EffectiveSeverity > highest {
			highest = f.EffectiveSeverity
		}
	}
	for _, c := range d.NewCVEs {
		if c.KEV && checks.SeverityCritical > highest {
			highest = checks.SeverityCritical
		}
		if c.Severity > highest {
			highest = c.Severity
		}
	}
	for _, ev := range d.Events {
		if ev.Severity > highest {
			highest = ev.Severity
		}
	}
	switch highest {
	case checks.SeverityCritical:
		return "urgent"
	case checks.SeverityHigh:
		return "high"
	default:
		return "default"
	}
}

// truncate clips s to at most maxLen bytes on a valid UTF-8 rune boundary with
// an ellipsis so platforms with strict message length limits accept it.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		cut := maxLen
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	cut := maxLen - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
