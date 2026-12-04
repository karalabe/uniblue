// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package server

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/karalabe/uniblue/internal/config"
)

func TestPersistedLogoutIgnoresUnknownSessions(t *testing.T) {
	const token = "dashboard-token"
	statePath := filepath.Join(t.TempDir(), "state.json")
	start := func() http.Handler {
		e := NewDemoEngineForTest(t)
		e.cfg.State.Path = statePath
		e.opts.APIToken = token
		return e.testHandler(t)
	}
	handler := start()
	request := func(method, path, cookie string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://127.0.0.1"+path, nil)
		if method == http.MethodPost {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, path, rec.Code, want)
		}
		return rec
	}
	const session = "/api/v1/session"
	const state = "/api/v1/state"
	login := func() string {
		t.Helper()
		for _, ck := range request(http.MethodPost, session, "", http.StatusOK).Result().Cookies() {
			if ck.Name == sessionCookieName {
				return ck.Value
			}
		}
		t.Fatal("missing session cookie")
		return ""
	}
	loggedOut, active := login(), login()
	path := statePath + ".sessions.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(active)) || bytes.Contains(raw, []byte(token)) {
		t.Fatal("session file contains a reusable credential")
	}

	handler = start()
	request(http.MethodGet, state, loggedOut, http.StatusOK)
	request(http.MethodDelete, session, loggedOut, http.StatusOK)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Perm() != 0o600 {
		t.Fatalf("session file mode = %v, want 0600", before.Mode())
	}
	for i := range 3 * maxActiveSessions {
		request(http.MethodDelete, session, fmt.Sprintf("%064x", i), http.StatusOK)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("unknown logout replaced or modified the session file")
	}
	request(http.MethodGet, state, loggedOut, http.StatusUnauthorized)
	handler = start()
	request(http.MethodGet, state, loggedOut, http.StatusUnauthorized)
	request(http.MethodGet, state, active, http.StatusOK)
}

func TestSessionStoreEvictionAndFailedCommit(t *testing.T) {
	now := time.Now()
	s := sessionStore{nowFn: func() time.Time { return now }}
	const token = "test-token"
	// Keep one session strictly older than the others.
	first, err := s.create(token)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	var last string
	for range maxActiveSessions {
		last, err = s.create(token)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(s.data.Expires) != maxActiveSessions {
		t.Fatalf("active sessions = %d, want %d", len(s.data.Expires), maxActiveSessions)
	}
	if valid, err := s.lookup(first, token, false); valid || err != nil {
		t.Fatalf("evicted session lookup = %v, %v", valid, err)
	}
	// A directory at the file destination makes atomic replacement fail.
	s.path = t.TempDir()
	if _, err := s.lookup(last, token, true); err == nil {
		t.Fatal("logout succeeded despite a failed commit")
	}
	if valid, err := s.lookup(last, token, false); !valid || err != nil {
		t.Fatalf("session after failed commit = %v, %v", valid, err)
	}
	s.path = filepath.Join(s.path, "sessions.json")
	if valid, err := s.lookup(last, token, true); !valid || err != nil {
		t.Fatalf("retry logout = %v, %v", valid, err)
	}
}

// TestAuthFailureHistory doubles the next lockout after a recent one and starts over
// after a quiet window.
func TestAuthFailureHistory(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name       string
		idle, want time.Duration
	}{
		{"recent", time.Second, 30 * time.Minute},
		{"stale", time.Hour, 15 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const ip = "192.0.2.5"
			end := now.Add(-tc.idle)
			l := authFailureLimiter{clients: map[string]authAttemptState{
				ip: {lockouts: 1, lastSeen: end.Add(-15 * time.Minute), lockedUntil: end},
			}, nowFn: func() time.Time { return now }}
			for i := 1; i <= 5; i++ {
				retry := l.attempt(ip, false)
				if i < 5 && retry != 0 || i == 5 && retry != tc.want {
					t.Fatalf("failure %d: retry after %s", i, retry)
				}
			}
		})
	}
}

// TestAuthTrustedProxy checks which address the limiter keys for direct peers, trusted
// addresses and CIDRs, and ambiguous forwarding headers. Every login forwards https and
// must get a Secure cookie, even without a trusted proxy.
func TestAuthTrustedProxy(t *testing.T) {
	const peer, client = "192.0.2.1", "2001:db8::1"
	for _, tc := range []struct {
		name, trusted string
		forwarded     []string
		wantIP        string
	}{
		{"direct", "", []string{client}, peer},
		{"proxy", "198.51.100.7, 192.0.2.1", []string{client}, client},
		{"CIDR", "192.0.2.0/30", []string{client}, client},
		{"mapped CIDR", "::ffff:192.0.2.0/126", []string{client}, client},
		{"outside CIDR", "192.0.2.4/30", []string{client}, peer},
		{"invalid entry", "not-a-prefix", []string{client}, peer},
		{"chain", peer, []string{"198.51.100.7, " + client}, peer},
		{"two fields", peer, []string{"198.51.100.7", client}, peer},
		{"not an IP", peer, []string{"unknown"}, peer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("UNIBLUE_TRUSTED_PROXIES", tc.trusted)
			var logs bytes.Buffer
			e := &Engine{opts: Options{APIToken: "configured"}, logger: slog.New(slog.NewTextHandler(&logs, nil))}
			h := e.testHandler(t)
			if tc.name == "invalid entry" && !strings.Contains(logs.String(), tc.trusted) {
				t.Errorf("missing warning for %q", tc.trusted)
			}
			req := httptest.NewRequest(http.MethodPost, "http://localhost/api/v1/session", nil)
			req.RemoteAddr = "[::ffff:" + peer + "]:12345"
			req.Header.Set("Authorization", "Bearer configured")
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header["X-Forwarded-For"] = tc.forwarded
			now := time.Now()
			e.authLimiter.nowFn = func() time.Time { return now }
			e.authLimiter.clients = map[string]authAttemptState{tc.wantIP: {lockedUntil: now.Add(time.Minute)}}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
				t.Errorf("expected the lockout for %s, got %d %s", tc.wantIP, rec.Code, rec.Body.String())
			}
			now = now.Add(time.Minute)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			cookies := rec.Result().Cookies()
			if rec.Code != http.StatusOK || len(cookies) != 1 || !cookies[0].Secure {
				t.Fatalf("login status %d, want one Secure cookie", rec.Code)
			}
		})
	}
}

// TestSessionAuthFailureReset checks that a valid session clears its address's
// failures but leaves an active lockout in place, even beside an outdated Bearer token.
func TestSessionAuthFailureReset(t *testing.T) {
	e := newTestEngine()
	e.opts.APIToken = "configured"
	h := e.testHandler(t)
	cookie, err := e.sessions.create(e.opts.APIToken)
	if err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.3"
	now := time.Now()
	e.authLimiter.nowFn = func() time.Time { return now }
	for _, locked := range []bool{false, true} {
		st := authAttemptState{failures: 4, lastSeen: now, windowStart: now}
		if locked {
			st = authAttemptState{lockouts: 1, lockedUntil: now.Add(time.Minute), lastSeen: now}
		}
		e.authLimiter.clients = map[string]authAttemptState{ip: st}
		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/session", nil)
		req.RemoteAddr = ip + ":8080"
		req.Header.Set("Authorization", "Bearer outdated")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"authenticated":true`) {
			t.Fatalf("valid session returned %d %s", rec.Code, rec.Body.String())
		}
		if got, exists := e.authLimiter.clients[ip]; exists != locked || locked && got != st {
			t.Fatalf("locked=%t: unexpected record %+v", locked, got)
		}
	}
}

// TestSessionQuarantine moves each malformed session file aside with mode 0600 and
// drops its sessions. A new login after recovery survives a restart.
func TestSessionQuarantine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sessions.json")
	const token = "configured"
	old := strings.Repeat("a", 64)
	rejected := map[string]bool{
		"{": true, `{}`: true, `{"token_hash":"invalid","expires":{}}`: true,
		fmt.Sprintf(`{"token_hash":%q,"expires":{%q:4102444800,"invalid":123}}`, sessionDigest(token), sessionDigest(old)): true,
	}
	for raw := range rejected {
		if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		s := sessionStore{path: path}
		if valid, err := s.lookup(old, token, false); valid || err != nil {
			t.Fatalf("old session: valid=%t err=%v", valid, err)
		}
	}
	files, err := filepath.Glob(path + ".corrupt-*")
	if err != nil || len(files) != len(rejected) {
		t.Fatalf("found %d quarantines, want %d: %v", len(files), len(rejected), err)
	}
	for _, file := range files {
		if info, err := os.Stat(file); err != nil || info.Mode() != 0o600 {
			t.Fatalf("quarantine must be a private file: %v", err)
		}
		raw, err := os.ReadFile(file)
		if err != nil || !rejected[string(raw)] {
			t.Fatalf("quarantine does not preserve a distinct original file: %v", err)
		}
		delete(rejected, string(raw))
	}
	s := sessionStore{path: path}
	cookie, err := s.create(token)
	if err != nil {
		t.Fatal(err)
	}
	restarted := sessionStore{path: path}
	if valid, err := restarted.lookup(cookie, token, false); !valid || err != nil {
		t.Fatalf("new session after recovery: valid=%t err=%v", valid, err)
	}
}

// TestSessionIOFailure leaves an unreadable session store in place without quarantine.
// Bearer access still works, a cookie gets a session error, and logout clears it.
func TestSessionIOFailure(t *testing.T) {
	e := NewDemoEngineForTest(t)
	e.cfg.State.Path = filepath.Join(t.TempDir(), "state")
	e.opts.APIToken = "configured"
	path := e.cfg.State.Path + ".sessions.json"
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	h := e.testHandler(t)
	for _, tc := range []struct {
		method, path, bearer string
		status               int
		body                 string
	}{
		{http.MethodGet, "health", "configured", http.StatusOK, `"status":"ok"`},
		{http.MethodGet, "health", "", http.StatusInternalServerError, `"error":"session_error"`},
		{http.MethodDelete, "session", "", http.StatusInternalServerError, `"error":"session_error"`},
	} {
		req := httptest.NewRequest(tc.method, "http://localhost/api/v1/"+tc.path, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: strings.Repeat("0", 64)})
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.body) {
			t.Errorf("%s %s: got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if tc.method == http.MethodDelete {
			cookies := rec.Result().Cookies()
			if len(cookies) != 1 || cookies[0].Name != sessionCookieName || cookies[0].MaxAge >= 0 {
				t.Error("logout did not clear cookie")
			}
		}
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatalf("store path replaced: %v", err)
	}
	if files, err := filepath.Glob(path + ".corrupt-*"); err != nil || len(files) != 0 {
		t.Fatalf("unexpected quarantine on I/O failure: %v, %v", files, err)
	}
}

// TestServeListenerAuth requires a token on non-loopback sockets and on loopback behind
// allowed hosts or trusted proxies. Concurrent and restarted listeners share one
// generated token, even in a group-writable directory.
func TestServeListenerAuth(t *testing.T) {
	for _, tc := range []struct {
		ip, token, proxy string
		generated        bool
	}{
		{"0.0.0.0", "", "", true}, {"::", "", "", true}, {"192.0.2.4", "", "", true},
		{"127.0.0.1", "", "", false}, {"::1", "", "", false},
		{"::1", "configured", "", false}, {"192.0.2.4", "configured", "", false},
		{"127.0.0.1", "", "allowed hosts", true}, {"::1", "", "UNIBLUE_ALLOWED_HOSTS", true}, {"::1", "", "UNIBLUE_TRUSTED_PROXIES", true},
	} {
		t.Run(tc.ip+"/"+tc.token+"/"+tc.proxy, func(t *testing.T) {
			t.Setenv("UNIBLUE_API_TOKEN", tc.token)
			t.Setenv("UNIBLUE_ALLOWED_HOSTS", "")
			t.Setenv("UNIBLUE_TRUSTED_PROXIES", "")
			var opts Options
			switch tc.proxy {
			case "allowed hosts":
				opts.AllowedHosts = []string{"console.example"}
			case "UNIBLUE_ALLOWED_HOSTS":
				t.Setenv(tc.proxy, "console.example")
			case "UNIBLUE_TRUSTED_PROXIES":
				t.Setenv(tc.proxy, "127.0.0.1")
			}
			dir := t.TempDir()
			if err := os.Chmod(dir, 0775); err != nil {
				t.Fatal(err)
			}
			cfg := &config.Config{}
			cfg.State.Path = filepath.Join(dir, "custom.state")
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			start := func() *http.Server {
				e := &Engine{cfg: cfg, logger: logger, opts: opts}
				srv, err := e.dashboardServer(t.Context(), net.ParseIP(tc.ip))
				if err != nil {
					t.Errorf("startup: %v", err)
				}
				return srv
			}
			var servers []*http.Server
			if tc.generated {
				other := make(chan *http.Server, 1)
				go func() { other <- start() }()
				servers = append(servers, start(), <-other)
			}
			servers = append(servers, start())
			if t.Failed() {
				return
			}
			token, path := tc.token, cfg.State.Path+".api-token"
			if tc.generated {
				if info, err := os.Lstat(path); err != nil || info.Mode() != 0o600 {
					t.Fatalf("missing private token file: %v", err)
				}
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				token = strings.TrimSpace(string(b))
				if raw, err := hex.DecodeString(strings.TrimPrefix(token, "ub_")); err != nil || len(raw) != 32 || !strings.Contains(logs.String(), path) {
					t.Fatal("expected a 256-bit hex token and its location in the log")
				}
				if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
					t.Fatalf("state directory contains %d files: %v", len(files), err)
				}
			} else if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected sidecar: %v", err)
			}
			for _, srv := range servers {
				req := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/health", nil)
				rec := httptest.NewRecorder()
				srv.Handler.ServeHTTP(rec, req)
				if token != "" {
					if rec.Code != http.StatusUnauthorized || strings.Contains(logs.String(), token) {
						t.Fatalf("expected a private credential and 401, got %d", rec.Code)
					}
					req.Header.Set("Authorization", "Bearer "+token)
					rec = httptest.NewRecorder()
					srv.Handler.ServeHTTP(rec, req)
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("health returned %d", rec.Code)
				}
			}
			ts := httptest.NewUnstartedServer(nil)
			ts.Config = servers[0]
			ts.Start()
			defer ts.Close()
			for _, tc := range []struct{ method, target, header string }{
				{"GET", "/api/v1/health", "Forwarded"}, {"GET", "/", "X-Forwarded-Port"}, {"GET", "/", "X-Real-IP"},
				{"OPTIONS", "*", "X-Forwarded-For"}, {"OPTIONS", "*", ""},
			} {
				req, err := http.NewRequestWithContext(t.Context(), tc.method, ts.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.URL.Opaque = tc.target
				if tc.header != "" {
					req.Header.Set(tc.header, "")
				}
				if token != "" {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				res, err := ts.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if token != "" || tc.header == "" {
					if res.StatusCode != http.StatusOK {
						t.Errorf("%s %s: got %d", tc.method, tc.target, res.StatusCode)
					}
				} else if res.StatusCode != http.StatusForbidden || !bytes.Contains(body, []byte("UNIBLUE_API_TOKEN")) || !bytes.Contains(body, []byte("UNIBLUE_TRUSTED_PROXIES")) {
					t.Errorf("tokenless %s %s with %s: want 403 and proxy setup instructions, got %d", tc.method, tc.target, tc.header, res.StatusCode)
				}
			}
		})
	}
}

// TestServeRejectsUnsafeTokenFiles refuses to start with a malformed, pin-shaped,
// readable, symlinked, or foreign-owned token file, without changing or revealing it.
func TestServeRejectsUnsafeTokenFiles(t *testing.T) {
	t.Setenv("UNIBLUE_API_TOKEN", "")
	for _, tc := range []struct {
		name, value, reason string
		fileMode            os.FileMode
	}{
		{"invalid", "malformed-test-value", "invalid API token file; remove it to generate a new token or set UNIBLUE_API_TOKEN", 0o600},
		{"pin record", strings.Repeat("d", 64), "invalid API token file", 0o600},
		{"readable", strings.Repeat("a", 64), "mode 0600", 0o644},
		{"symlink", strings.Repeat("b", 64), "regular file", 0o600},
		{"different owner", strings.Repeat("c", 64), "owned by the running user", 0o600},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			var logs bytes.Buffer
			e := &Engine{cfg: &config.Config{}, logger: slog.New(slog.NewTextHandler(&logs, nil))}
			e.cfg.State.Path = filepath.Join(dir, "state")
			path := e.cfg.State.Path + ".api-token"
			target := path
			if tc.name == "symlink" {
				target += ".target"
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(target, []byte(tc.value), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(target, tc.fileMode); err != nil {
				t.Fatal(err)
			}
			if tc.name == "different owner" {
				if os.Geteuid() != 0 {
					t.Skip("chown requires root")
				}
				if err := os.Chown(target, 1, -1); err != nil {
					t.Fatal(err)
				}
			}
			srv, err := e.dashboardServer(t.Context(), net.IPv4zero)
			if srv != nil || err == nil || !strings.Contains(err.Error(), tc.reason) ||
				strings.Contains(err.Error()+logs.String(), tc.value) {
				t.Fatalf("startup did not reject the file privately with reason %q", tc.reason)
			}
			if b, err := os.ReadFile(target); err != nil || string(b) != tc.value {
				t.Fatal("rejected file changed")
			}
		})
	}
}
