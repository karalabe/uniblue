// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cve

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCVECacheRejectsCorruptLocalFeedAndPastYear404(t *testing.T) {
	validJSON := []byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2024-99001","descriptions":[{"lang":"en","value":"test vuln"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*","versionEndExcluding":"1.27.0"}]}]}]}}]}`)
	sum := sha256.Sum256(validJSON)
	validSHA := hex.EncodeToString(sum[:])

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(validJSON)
	_ = gzw.Close()
	validGZ := gzBuf.Bytes()

	return404ForPastYear := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
		case "/nvdcve-2.0-2024.meta":
			if return404ForPastYear {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprintf(w, "lastModifiedDate:2026-01-01T00:00:00Z\nsha256:%s\n", validSHA)
		case "/nvdcve-2.0-2024.json.gz":
			_, _ = w.Write(validGZ)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cache := NewCache(dir)
	cache.nvdBaseURL = srv.URL
	cache.kevURL = srv.URL + "/kev.json"
	opts := SyncOptions{
		SinceYear: 2024,
		EndYear:   2024,
	}

	// First sync builds valid cache.
	st, err := cache.Sync(context.Background(), opts)
	if err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	if st.VendorCount != 1 {
		t.Fatalf("expected 1 vendor after initial sync, got %d", st.VendorCount)
	}

	// Corrupt the cached local yearly feed file with an HTML error page while
	// keeping .meta SHA identical: the next sync must detect corruption and
	// re-download cleanly instead of reusing the corrupt file.
	feedPath := filepath.Join(dir, "feeds", "nvdcve-2.0-2024.json.gz")
	if err := os.WriteFile(feedPath, []byte("<html>502 Bad Gateway</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Sync(context.Background(), opts); err != nil {
		t.Fatalf("sync after local feed corruption should recover via re-download, got: %v", err)
	}
	if _, err := cache.feedDigest(t.Context(), feedPath, validSHA); err != nil {
		t.Fatalf("expected healed feed file to verify cleanly, got: %v", err)
	}

	// A past-year 404 on .meta must return an error instead of silently skipping.
	if time.Now().UTC().Year() > 2024 {
		return404ForPastYear = true
		if _, err := cache.Sync(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "fetch meta 2024: HTTP 404") {
			t.Fatalf("past-year metadata response: got %v, want HTTP 404 for 2024", err)
		}
	}
}

func TestCVEProductSummaryHeadlineFourPartBuildBeyondMaxAffected(t *testing.T) {
	s := ProductSummary{
		Product: Product{
			Label:   "UniFi Network",
			Version: "7.2.95.1",
		},
		Confidence:         ConfidenceExact,
		TotalCVEs:          1,
		MaxAffectedVersion: "7.2.95",
	}
	got := s.Headline()
	if !strings.Contains(got, "verify > 7.2.95.x") {
		t.Fatalf("expected 4-part build beyond 3-part MaxAffectedVersion to emit verify hint, got %q", got)
	}
}

func TestCVECacheCleansStaleArtifactsMergesCollisionsResumesAndGuardsCurrentYear404(t *testing.T) {
	curYear := time.Now().UTC().Year()
	feedJSON := []byte(`{"vulnerabilities":[
		{"cve":{"id":"CVE-2026-10001","descriptions":[{"lang":"en","value":"v1"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.1,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionEndExcluding":"2.0"}]}]}]}},
		{"cve":{"id":"CVE-2026-10002","descriptions":[{"lang":"en","value":"v2"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.1,"baseSeverity":"CRITICAL"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme.:gadget:*:*:*:*:*:*:*:*","versionEndExcluding":"3.0"}]}]}]}}
	]}`)
	sum := sha256.Sum256(feedJSON)
	shaHex := hex.EncodeToString(sum[:])

	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write(feedJSON)
	_ = gzw.Close()
	feedGZ := gzBuf.Bytes()

	feedGets := 0
	return404 := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			_, _ = w.Write([]byte(`{"vulnerabilities":[]}`))
		case fmt.Sprintf("/nvdcve-2.0-%d.meta", curYear):
			if return404 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = fmt.Fprintf(w, "sha256:%s\n", shaHex)
		case fmt.Sprintf("/nvdcve-2.0-%d.json.gz", curYear):
			feedGets++
			_, _ = w.Write(feedGZ)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	// Plant stale spill dir and temp files from a simulated earlier hard kill.
	staleSpill := filepath.Join(dir, ".index-stale123")
	if err := os.MkdirAll(staleSpill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleSpill, "bucket-00.ndjson"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	feedsDir := filepath.Join(dir, "feeds")
	if err := os.MkdirAll(feedsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleTmp := filepath.Join(feedsDir, "nvdcve-2.0-2024.json.gz.abc.tmp")
	if err := os.WriteFile(staleTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Pre-populate a valid feed archive simulating an interrupted first sync
	// before stats.json was written.
	preFeed := filepath.Join(feedsDir, fmt.Sprintf("nvdcve-2.0-%d.json.gz", curYear))
	if err := os.WriteFile(preFeed, feedGZ, 0o600); err != nil {
		t.Fatal(err)
	}

	cache := NewCache(dir)
	cache.nvdBaseURL = srv.URL
	cache.kevURL = srv.URL + "/kev.json"
	opts := SyncOptions{SinceYear: curYear, EndYear: curYear}

	st, err := cache.Sync(context.Background(), opts)
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if feedGets != 0 {
		t.Fatalf("expected valid on-disk feed from interrupted first sync to be reused with 0 downloads, got %d", feedGets)
	}
	if _, err := os.Stat(staleSpill); !os.IsNotExist(err) {
		t.Fatalf("expected stale spill dir removed, stat err=%v", err)
	}
	if _, err := os.Stat(staleTmp); !os.IsNotExist(err) {
		t.Fatalf("expected stale feed temp file removed, stat err=%v", err)
	}
	// Colliding raw vendor names ("acme" and "acme.") must merge into 1 shard
	// without losing either CVE.
	if st.VendorCount != 1 {
		t.Fatalf("expected merged colliding vendors to produce 1 shard, got VendorCount=%d", st.VendorCount)
	}
	recs, err := cache.Search(context.Background(), "", SearchOptions{Vendor: "acme", Limit: 10})
	if err != nil || len(recs) != 2 {
		t.Fatalf("expected both colliding vendor CVEs preserved in acme shard, err=%v recs=%+v", err, recs)
	}

	// Once current year is in prevSHAs, a transient 404 on current year must fail
	// rather than silently dropping it from the index.
	return404 = true
	if _, err := cache.Sync(context.Background(), opts); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("fetch meta %d: HTTP 404", curYear)) {
		t.Fatalf("metadata response for previously synced year %d: %v", curYear, err)
	}
}

// TestForceRefreshRequiresPreviouslyPublishedYears verifies that a transient
// upstream 404 for an already-synced current-year feed fails the sync instead
// of dropping cached CVEs, even when SyncOptions.Force is enabled.
func TestForceRefreshRequiresPreviouslyPublishedYears(t *testing.T) {
	year := time.Now().UTC().Year()
	missing := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev.json" {
			fmt.Fprint(w, `{"vulnerabilities":[]}`)
			return
		}
		y := year - 1
		if strings.Contains(r.URL.Path, strconv.Itoa(year)) {
			y = year
		}
		feed := fmt.Sprintf(`{"vulnerabilities":[{"cve":{"id":"CVE-%d-50001","descriptions":[{"lang":"en","value":"fixture"}],"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:test:fixture:*:*:*:*:*:*:*:*"}]}]}]}}]}`, y)
		if y == year && missing {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(r.URL.Path, ".meta") {
			fmt.Fprintf(w, "sha256:%x\n", sha256.Sum256([]byte(feed)))
			return
		}
		gz := gzip.NewWriter(w)
		fmt.Fprint(gz, feed)
		gz.Close()
	}))
	defer srv.Close()
	cache := NewCache(t.TempDir())
	cache.nvdBaseURL = srv.URL
	cache.kevURL = srv.URL + "/kev.json"
	opts := SyncOptions{SinceYear: year - 1, EndYear: year}
	before, err := cache.Sync(context.Background(), opts)
	if err != nil || before.TotalCVEs != 2 {
		t.Fatalf("unexpected initial cache: %v %v", before, err)
	}
	missing = true
	opts.Force = true
	if _, err := cache.Sync(context.Background(), opts); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("fetch meta %d: HTTP 404", year)) {
		t.Fatalf("forced refresh with missing feed for %d: %v", year, err)
	}
}

// TestCleanupOnlyRemovesOwnedStagingFiles verifies that stale-sync cleanup
// leaves unrelated operator .tmp files in the cache root untouched.
func TestCleanupOnlyRemovesOwnedStagingFiles(t *testing.T) {
	root := t.TempDir()
	feeds, vendors := filepath.Join(root, "feeds"), filepath.Join(root, "vendors")
	for _, dir := range []string{feeds, vendors} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(root, "operator-export.tmp")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanupStaleSyncArtifacts(root, feeds, vendors)
	if _, err := os.Stat(file); err != nil {
		t.Fatal("unrelated file was removed from cache root")
	}
}

// refreshFixture returns a cache that syncs from a test server and the directory
// that server publishes, starting with an empty KEV catalog.
func refreshFixture(t *testing.T) (*Cache, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "kev.json"), []byte(`{"vulnerabilities":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(root)))
	t.Cleanup(srv.Close)
	c := NewCache(t.TempDir())
	c.nvdBaseURL, c.kevURL = srv.URL, srv.URL+"/kev.json"
	return c, root
}

// publishTestYear publishes a yearly archive of count advisories affecting vendor,
// or without CPE data when vendor is empty. Every advisory is published in 2023,
// so the archive year differs from the publication year.
func publishTestYear(t *testing.T, root string, year, count int, vendor string) {
	t.Helper()
	items := make([]string, count)
	for i := range items {
		items[i] = fmt.Sprintf(`{"cve":{"id":"CVE-%d-%04d","published":"2023-09-30T00:00:00.000","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:%s:widget:1:*:*:*:*:*:*:*"}]}]}]}}`, year, 1000+i, vendor)
		if vendor == "" {
			items[i] = fmt.Sprintf(`{"cve":{"id":"CVE-%d-%04d","published":"2023-09-30T00:00:00.000"}}`, year, 1000+i)
		}
	}
	feed := fmt.Sprintf(`{"format":"NVD_CVE","version":"2.0","totalResults":%d,"vulnerabilities":[%s]}`, count, strings.Join(items, ","))
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write([]byte(feed)); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(root, fmt.Sprintf("nvdcve-2.0-%d", year))
	if err := os.WriteFile(base+".json.gz", buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+".meta", fmt.Appendf(nil, "sha256:%X\n", sha256.Sum256([]byte(feed))), 0600); err != nil {
		t.Fatal(err)
	}
}

// TestRefreshRetainsPopulatedYear rejects a forced refresh that leaves an archive below half
// its peak count, even after an accepted withdrawal or against an index without per-archive
// counts. It keeps the last good feeds, index, and catalog. A new empty year still refreshes.
func TestRefreshRetainsPopulatedYear(t *testing.T) {
	for _, tc := range []struct {
		name      string
		remaining int
		legacy    bool
	}{{"empty", 0, false}, {"gradual depletion", 4, false}, {"forced legacy refresh", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cache, root := refreshFixture(t)
			publishTestYear(t, root, 2024, 10, "example")
			publishTestYear(t, root, 2025, 10, "other")
			publishTestYear(t, root, 2026, 0, "new")
			opts := SyncOptions{SinceYear: 2024, EndYear: 2026}
			if _, err := cache.Sync(t.Context(), opts); err != nil {
				t.Fatalf("new empty year: %v", err)
			}
			publishTestYear(t, root, 2024, 5, "example")
			before, err := cache.Sync(t.Context(), opts)
			if err != nil || before.TotalCVEs != 15 {
				t.Fatalf("ordinary withdrawal: %+v, %v", before, err)
			}
			peak := 10
			if tc.legacy {
				legacy := CacheStats{SchemaVersion: 2, YearSHAs: before.YearSHAs, TotalCVEs: 15, IndexedCPECVEs: 15, SyncedAt: before.SyncedAt, VendorCount: 2}
				if err := writeJSONAtomic(filepath.Join(cache.dir, "stats.json"), legacy); err != nil {
					t.Fatal(err)
				}
				peak = 5
			}
			opts.Force = true
			publishTestYear(t, root, 2024, tc.remaining, "example")
			if err := os.WriteFile(filepath.Join(root, "kev.json"), []byte(`{"vulnerabilities":[{"cveID":"CVE-2025-1000"}]}`), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.name == "empty" {
				// Remove the staged vendors directory, so only a count check that runs before
				// writing shards can report the depleted feed
				opts.Progress = func(msg string) {
					if strings.HasPrefix(msg, "Indexing ") {
						dirs, err := filepath.Glob(filepath.Join(cache.dir, indexStagePrefix+"*", "vendors"))
						if err != nil || len(dirs) != 1 {
							t.Fatalf("staged vendors directory: %v, %v", dirs, err)
						}
						if err := os.Remove(dirs[0]); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			want := fmt.Sprintf("feed 2024 advisory count is %d (peak %d)", tc.remaining, peak)
			if _, err := cache.Sync(t.Context(), opts); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "remove the cache directory to rebuild from scratch") {
				t.Errorf("replacement with %d advisories: %v", tc.remaining, err)
			}
			if stats, err := cache.Stats(); err != nil || !stats.SyncedAt.Equal(before.SyncedAt) || stats.TotalCVEs != 15 {
				t.Errorf("last good index changed: %+v, %v", stats, err)
			}
			if recs, err := cache.LookupVendor("example"); err != nil || len(recs) != 5 {
				t.Errorf("retained vendor advisories: got %d, %v; want 5", len(recs), err)
			}
			prod := Product{Vendors: []string{"example"}, Products: []string{"widget"}, Version: "1"}
			if matches, err := cache.MatchProducts([]Product{prod}, MatchOptions{}); err != nil || len(matches) != 5 {
				t.Errorf("retained product matches: got %d, %v; want 5", len(matches), err)
			}
			if _, err := cache.feedDigest(t.Context(), filepath.Join(cache.dir, "feeds", "nvdcve-2.0-2024.json.gz"), before.YearSHAs["2024"]); err != nil {
				t.Errorf("last good raw archive changed: %v", err)
			}
			if _, sha, err := readKEV(filepath.Join(cache.dir, "kev.json")); err != nil || sha != before.KEVSHA {
				t.Errorf("last good KEV catalog changed: %s, %v", sha, err)
			}
		})
	}
}

// TestMigrationWithoutPreviousArchive migrates a legacy index whose previous archive for a
// changed year is missing or no longer verifies, leaving that year without a baseline. An
// index without advisories still fails.
func TestMigrationWithoutPreviousArchive(t *testing.T) {
	for _, tc := range []struct {
		sinceYear int
		missing   bool
		remaining int
		wantTotal int
	}{{2024, false, 1, 3}, {2024, true, 1, 3}, {2025, true, 0, 0}} {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("since=%d/missing=%t/remaining=%d/force=%t", tc.sinceYear, tc.missing, tc.remaining, force), func(t *testing.T) {
				c, root := refreshFixture(t)
				publishTestYear(t, root, 2024, 2, "other")
				publishTestYear(t, root, 2025, 8, "example")
				opts := SyncOptions{SinceYear: tc.sinceYear, EndYear: 2025}
				st, err := c.Sync(t.Context(), opts)
				if err != nil {
					t.Fatal(err)
				}
				legacy := CacheStats{SchemaVersion: 2, YearSHAs: st.YearSHAs, TotalCVEs: st.TotalCVEs, IndexedCPECVEs: st.IndexedCPECVEs, VendorCount: st.VendorCount}
				if err := writeJSONAtomic(filepath.Join(c.dir, "stats.json"), legacy); err != nil {
					t.Fatal(err)
				}
				feeds := filepath.Join(c.dir, "feeds")
				if tc.missing {
					if err := os.Remove(filepath.Join(feeds, "nvdcve-2.0-2025.json.gz")); err != nil {
						t.Fatal(err)
					}
				} else {
					publishTestYear(t, feeds, 2025, 1, "example")
				}
				publishTestYear(t, root, 2025, tc.remaining, "example")
				opts.Force = force
				st, err = c.Sync(t.Context(), opts)
				if tc.wantTotal == 0 {
					if err == nil || !strings.Contains(err.Error(), "NVD feeds contain no advisories") {
						t.Fatalf("empty replacement index: %v", err)
					}
					return
				}
				if err != nil || st.TotalCVEs != tc.wantTotal {
					t.Fatalf("migration: %+v, %v", st, err)
				}
				if rows, err := c.LookupVendor("example"); err != nil || len(rows) != 1 || rows[0].ID != "CVE-2025-1000" {
					t.Fatalf("migrated vendor: %v, %v", rows, err)
				}
			})
		}
	}
}

// TestRefreshRepairsMissingShard distinguishes an unknown vendor from a missing expected
// shard, even when another shard takes its place on disk. Search and the CVE lookup
// fallback reject the missing shard too, and an unchanged sync restores it.
func TestRefreshRepairsMissingShard(t *testing.T) {
	cache, root := refreshFixture(t)
	if _, err := cache.Search(t.Context(), "widget", SearchOptions{}); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "run uniblue cve sync") {
		t.Errorf("uninitialized search: %v", err)
	}
	publishTestYear(t, root, 2024, 1, "example")
	publishTestYear(t, root, 2025, 1, "other")
	opts := SyncOptions{SinceYear: 2024, EndYear: 2025}
	if _, err := cache.Sync(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	vendors := filepath.Join(cache.dir, "vendors")
	if err := os.Remove(filepath.Join(cache.dir, "feeds", "nvdcve-2.0-2025.json.gz")); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(vendors, "example.json.gz")
	if err := os.WriteFile(shard, []byte("invalid gzip header"), 0600); err != nil {
		t.Fatal(err)
	}
	if rows, err := cache.Search(t.Context(), "widget", SearchOptions{}); !errors.Is(err, gzip.ErrHeader) || len(rows) != 0 {
		t.Errorf("search with corrupt example shard: %v, %v", rows, err)
	}
	if row, err := cache.LookupCVE(t.Context(), "CVE-2025-1000"); !errors.Is(err, gzip.ErrHeader) || row != nil {
		t.Errorf("shard fallback with corrupt example shard: %v, %v", row, err)
	}
	if err := os.Rename(shard, filepath.Join(vendors, "stray.json.gz")); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.Stats(); err == nil || !strings.Contains(err.Error(), `shard "example"`) {
		t.Errorf("stats with missing example shard: %v", err)
	}
	if _, err := cache.LookupVendor("EXAMPLE"); err == nil || !strings.Contains(err.Error(), `shard "example"`) {
		t.Errorf("lookup with missing example shard: %v", err)
	}
	if rows, err := cache.Search(t.Context(), "widget", SearchOptions{}); err == nil || !strings.Contains(err.Error(), `missing CVE vendor shard "example"`) || len(rows) != 0 {
		t.Errorf("search with missing example shard: %v, %v", rows, err)
	}
	if row, err := cache.LookupCVE(t.Context(), "CVE-2025-1000"); err == nil || !strings.Contains(err.Error(), `missing CVE vendor shard "example"`) || row != nil {
		t.Errorf("shard fallback with missing example shard: %v, %v", row, err)
	}
	if recs, err := cache.LookupVendor("unindexed"); err != nil || len(recs) != 0 {
		t.Errorf("unknown vendor: %v, %v", recs, err)
	}
	if _, err := cache.Sync(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if recs, err := cache.LookupVendor("example"); err != nil || len(recs) != 1 || recs[0].ID != "CVE-2024-1000" {
		t.Errorf("unchanged sync did not restore example: %v, %v", recs, err)
	}
}

// TestRefreshRequiresSHA256 rejects feed metadata whose checksum is short or not hexadecimal.
func TestRefreshRequiresSHA256(t *testing.T) {
	cache, root := refreshFixture(t)
	publishTestYear(t, root, 2024, 1, "example")
	for _, sha := range []string{"aabb", strings.Repeat("z", 64)} {
		if err := os.WriteFile(filepath.Join(root, "nvdcve-2.0-2024.meta"), []byte("sha256:"+sha+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := cache.Sync(t.Context(), SyncOptions{SinceYear: 2024, EndYear: 2024}); err == nil || !strings.Contains(err.Error(), "invalid sha256") {
			t.Errorf("metadata digest %q: got %v, want invalid sha256", sha, err)
		}
	}
}

// TestYearlyFeedByteLimits accepts an archive at both size limits and rejects one
// byte more when downloading a chunked response, verifying it, and indexing it.
// Verification also stops on cancellation.
func TestYearlyFeedByteLimits(t *testing.T) {
	const feed = `{"vulnerabilities":[]} `
	var archive bytes.Buffer
	z := gzip.NewWriter(&archive)
	fmt.Fprint(z, feed)
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush()
		w.Write(archive.Bytes())
	}))
	defer srv.Close()
	c := NewCache(t.TempDir())
	path := filepath.Join(c.dir, "year.json.gz")
	sha := fmt.Sprintf("%X", sha256.Sum256([]byte(feed)))
	c.compressedLimit, c.expandedLimit = int64(archive.Len()), int64(len(feed))
	if n, err := c.downloadFeedFile(t.Context(), srv.URL, path, sha); err != nil || n != int64(archive.Len()) {
		t.Fatalf("download at both limits: got %d bytes, %v", n, err)
	}
	decode := func() error {
		_, _, err := c.streamNVDFeed(t.Context(), path, nil, nil, nil)
		return err
	}
	if err := decode(); err != nil {
		t.Fatalf("decode at limit: %v", err)
	}
	c.compressedLimit--
	if _, err := c.downloadFeedFile(t.Context(), srv.URL, path, sha); err == nil || !strings.Contains(err.Error(), "compressed NVD feed exceeds") {
		t.Errorf("chunked transfer over limit: %v", err)
	}
	c.compressedLimit++
	c.expandedLimit--
	if _, err := c.feedDigest(t.Context(), path, sha); err == nil || !strings.Contains(err.Error(), "expanded NVD feed exceeds") {
		t.Errorf("digest over limit: %v", err)
	}
	if err := decode(); err == nil || !strings.Contains(err.Error(), "expanded NVD feed exceeds") {
		t.Errorf("decode over limit: %v", err)
	}
	c.expandedLimit++
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.feedDigest(ctx, path, sha); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled digest: %v", err)
	}
}

// TestRefreshLimitsIndividualJSONValues checks that the decoder budget applies to
// each field and advisory rather than to a run of small records.
func TestRefreshLimitsIndividualJSONValues(t *testing.T) {
	c, root := refreshFixture(t)
	publishTestYear(t, root, 2024, 10, "example")
	c.valueLimit = 256
	opts := SyncOptions{SinceYear: 2024, EndYear: 2024}
	if st, err := c.Sync(t.Context(), opts); err != nil || st.TotalCVEs != 10 {
		t.Fatalf("ten small records: %+v, %v", st, err)
	}
	for _, feed := range []string{
		`{"metadata":"` + strings.Repeat("a", 256) + `","vulnerabilities":[]}`,
		`{"vulnerabilities":[{"cve":{"id":"CVE-2024-1000","descriptions":[{"lang":"en","value":"` + strings.Repeat("a", 256) + `"}]}}]}`,
	} {
		path := filepath.Join(root, "local.json.gz")
		if _, err := writeGzipJSONAtomic(path, json.RawMessage(feed)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.streamNVDFeed(t.Context(), path, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "NVD feed value exceeds 256 bytes") {
			t.Errorf("oversized value: %v", err)
		}
	}
}

// TestIndexInstallRestoresLastGoodFiles fails the last rename of a publication and checks
// that the restore brings back a replaced shard, a retired shard, and the original stats.
func TestIndexInstallRestoresLastGoodFiles(t *testing.T) {
	c, root := refreshFixture(t)
	publishTestYear(t, root, 2024, 1, "example")
	publishTestYear(t, root, 2025, 1, "other")
	before, err := c.Sync(t.Context(), SyncOptions{SinceYear: 2024, EndYear: 2025})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := os.MkdirTemp(c.dir, ".uniblue-index-*")
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"vendors", "feeds"} {
		if err := os.Mkdir(filepath.Join(stage, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writeGzipJSONAtomic(filepath.Join(stage, "vendors", "example.json.gz"), []Record{}); err != nil {
		t.Fatal(err)
	}
	if err := c.publishRefresh(t.Context(), stage, false); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "stats.json") {
		t.Fatalf("missing staged stats: %v", err)
	}
	if st, err := c.Stats(); err != nil || !st.SyncedAt.Equal(before.SyncedAt) {
		t.Fatalf("restored stats: %+v, %v", st, err)
	}
	for vendor, id := range map[string]string{"example": "CVE-2024-1000", "other": "CVE-2025-1000"} {
		if recs, err := c.LookupVendor(vendor); err != nil || len(recs) != 1 || recs[0].ID != id {
			t.Errorf("restored vendor %s: got %+v, %v", vendor, recs, err)
		}
	}
}

// TestRefreshRetainsMatchableRecords rejects a refresh whose matchable or KEV count falls
// below half its peak, even without per-archive matchable counts. A new empty archive
// still joins the index.
func TestRefreshRetainsMatchableRecords(t *testing.T) {
	for _, tc := range []struct{ name, reason string }{
		{"NVD", "feed 2024 matchable advisory count is 0 (peak 6)"},
		{"NVD without archive coverage metadata", "feed 2024 matchable advisory count is 0 (peak 3)"},
		{"KEV depleted", "KEV entry count is 1 (peak 4)"},
		{"KEV empty", "KEV entry count is 0 (peak 4)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, root := refreshFixture(t)
			publishTestYear(t, root, 2024, 6, "example")
			publishTestYear(t, root, 2025, 10, "other")
			kev := filepath.Join(root, "kev.json")
			catalog := func(count int) {
				t.Helper()
				entries := make([]kevEntry, 0, count)
				for i := range count {
					entries = append(entries, kevEntry{CVEID: fmt.Sprintf("CVE-2024-%04d", 1000+i)})
				}
				if err := writeJSONAtomic(kev, map[string]any{"vulnerabilities": entries}); err != nil {
					t.Fatal(err)
				}
			}
			catalog(4)
			opts := SyncOptions{SinceYear: 2024, EndYear: 2025}
			if _, err := c.Sync(t.Context(), opts); err != nil {
				t.Fatal(err)
			}
			publishTestYear(t, root, 2026, 0, "")
			publishTestYear(t, root, 2024, 3, "example")
			catalog(2)
			opts.EndYear++
			before, err := c.Sync(t.Context(), opts)
			if err != nil || before.IndexedCPECVEs != 13 || before.KEVCount != 2 {
				t.Fatalf("new empty year: %+v, %v", before, err)
			}
			if tc.name == "NVD without archive coverage metadata" {
				before.FeedMatchable, before.FeedPeaks = nil, nil
				if err := writeJSONAtomic(filepath.Join(c.dir, "stats.json"), before); err != nil {
					t.Fatal(err)
				}
			}
			switch tc.name {
			case "KEV depleted":
				catalog(1)
			case "KEV empty":
				catalog(0)
			default:
				publishTestYear(t, root, 2024, 3, "")
			}
			if _, err := c.Sync(t.Context(), opts); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("refresh: got %v, want %s", err, tc.reason)
			}
			recs, err := c.LookupVendor("example")
			if err != nil || len(recs) != 3 || !recs[0].KEV {
				t.Errorf("retained records: %+v, %v", recs, err)
			}
			if st, err := c.Stats(); err != nil || !st.SyncedAt.Equal(before.SyncedAt) {
				t.Errorf("retained stats: %+v, %v", st, err)
			}
			if err := os.WriteFile(filepath.Join(c.dir, refreshMarker), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Sync(t.Context(), opts); err == nil || !strings.Contains(err.Error(), tc.reason+"; remove the cache directory to rebuild from scratch") {
				t.Errorf("depleted rebuild: %v", err)
			}
		})
	}
}

// TestInterruptedRefresh rejects reads of an interrupted publication. The next sync
// restores the previous index and catalog before contacting upstream, and keeps the
// journal while the restore fails.
func TestInterruptedRefresh(t *testing.T) {
	c, root := refreshFixture(t)
	publishTestYear(t, root, 2024, 1, "example")
	opts := SyncOptions{SinceYear: 2024, EndYear: 2024}
	before, err := c.Sync(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(c.dir, ".uniblue-index-123")
	for _, dir := range []string{"feeds", "vendors"} {
		if err := os.MkdirAll(filepath.Join(stage, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	newShard := filepath.Join("vendors", "new.json.gz")
	if _, err := writeGzipJSONAtomic(filepath.Join(stage, newShard), []Record{{ID: "CVE-2024-2000"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "kev.json"), []byte(`{"vulnerabilities":[{"cveID":"CVE-2024-2000"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	files, _, err := c.prepareRefresh(stage, false)
	if err != nil {
		t.Fatal(err)
	}
	// Interrupt after the catalog replacement and shard retirement but before touching stats
	for _, file := range files {
		if file.Path == "stats.json" {
			break
		}
		live := filepath.Join(c.dir, file.Path)
		if file.MoveBackup {
			if err := os.Rename(live, filepath.Join(stage, "rollback", file.Path)); err != nil {
				t.Fatal(err)
			}
		} else if file.Retire {
			if err := os.Remove(live); err != nil {
				t.Fatal(err)
			}
		}
		if !file.Retire {
			if err := os.Rename(filepath.Join(stage, file.Path), live); err != nil {
				t.Fatal(err)
			}
		}
	}
	next := NewCache(c.dir)
	next.nvdBaseURL, next.kevURL = c.nvdBaseURL, c.kevURL
	c = next
	const incomplete = "CVE refresh is incomplete (run uniblue cve sync)"
	if _, err := c.LookupVendor("example"); err == nil || err.Error() != incomplete {
		t.Errorf("partial lookup: %v", err)
	}
	if _, err := c.Search(t.Context(), "", SearchOptions{}); err == nil || err.Error() != incomplete {
		t.Errorf("partial search: %v", err)
	}
	if _, err := c.Stats(); err == nil || err.Error() != incomplete {
		t.Errorf("partial stats: %v", err)
	}
	if err := os.Remove(filepath.Join(root, "kev.json")); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(stage, "journal.json")
	if err := os.Rename(journal, journal+".held"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sync(t.Context(), opts); err == nil || !strings.Contains(err.Error(), journal) {
		t.Fatalf("unreadable journal: %v", err)
	}
	if err := os.Remove(journal); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(journal+".held", journal); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(stage, "rollback", "vendors", "example.json.gz")
	if err := os.Rename(backup, backup+".held"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sync(t.Context(), opts); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "restore interrupted CVE refresh") {
		t.Fatalf("incomplete rollback: %v", err)
	}
	if _, err := c.LookupVendor("example"); err == nil || err.Error() != incomplete {
		t.Errorf("read after failed rollback: %v", err)
	}
	if err := os.Rename(backup+".held", backup); err != nil {
		t.Fatalf("unrestored staging directory lost: %v", err)
	}
	if _, err := c.Sync(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("offline refresh: %v", err)
	}
	if st, err := c.Stats(); err != nil || !st.SyncedAt.Equal(before.SyncedAt) {
		t.Errorf("recovered stats: %+v, %v", st, err)
	}
	if _, digest, err := readKEV(filepath.Join(c.dir, "kev.json")); err != nil || digest != before.KEVSHA {
		t.Errorf("recovered catalog checksum: %s, %v", digest, err)
	}
	if recs, err := c.LookupVendor("example"); err != nil || len(recs) != 1 || recs[0].ID != "CVE-2024-1000" {
		t.Errorf("recovered records: %+v, %v", recs, err)
	}
	if _, err := os.Stat(filepath.Join(c.dir, newShard)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("newly installed shard after rollback: %v", err)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("completed rollback left staging directory: %v", err)
	}
}

// TestRebuildWithoutJournal checks that a malformed marker or an unusable journal forces a
// rebuild from upstream and keeps unverified records unavailable while the rebuild fails.
func TestRebuildWithoutJournal(t *testing.T) {
	for _, damage := range []string{"truncated marker", "missing journal", "damaged journal"} {
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/force=%t", damage, force), func(t *testing.T) {
				c, root := refreshFixture(t)
				publishTestYear(t, root, 2024, 1, "example")
				opts := SyncOptions{SinceYear: 2024, EndYear: 2024}
				if _, err := c.Sync(t.Context(), opts); err != nil {
					t.Fatal(err)
				}
				// Empty the live shard, since a valid shard count cannot show which generation it holds
				if _, err := writeGzipJSONAtomic(filepath.Join(c.dir, "vendors", "example.json.gz"), []Record{}); err != nil {
					t.Fatal(err)
				}
				marker := filepath.Join(c.dir, refreshMarker)
				if damage == "truncated marker" {
					if err := os.WriteFile(marker, []byte(`{"stage":`), 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					st := refreshState{Stage: indexStagePrefix + "lost", JournalSHA: strings.Repeat("f", 64)}
					if err := writeJSONAtomic(marker, st); err != nil {
						t.Fatal(err)
					}
					if damage == "damaged journal" {
						if err := os.Mkdir(filepath.Join(c.dir, st.Stage), 0700); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(filepath.Join(c.dir, st.Stage, "journal.json"), []byte("[]"), 0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				opts.Force = force
				kev := filepath.Join(root, "kev.json")
				if err := os.Rename(kev, kev+".held"); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Sync(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "fetch cisa kev: HTTP 404") {
					t.Fatalf("offline rebuild: %v", err)
				}
				if _, err := c.Stats(); err == nil || !strings.Contains(err.Error(), "CVE refresh is incomplete") {
					t.Fatalf("partial cache after failed rebuild: %v", err)
				}
				if err := os.Rename(kev+".held", kev); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Sync(t.Context(), opts); err != nil {
					t.Fatal(err)
				}
				if rows, err := c.LookupVendor("example"); err != nil || len(rows) != 1 || rows[0].ID != "CVE-2024-1000" {
					t.Errorf("rebuilt records: %+v, %v", rows, err)
				}
			})
		}
	}
}

// TestQuerySpanningRefresh rejects product history when a publication separates
// the vendor shard read from the KEV catalog read.
func TestQuerySpanningRefresh(t *testing.T) {
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo is unavailable")
	}
	c, root := refreshFixture(t)
	publishTestYear(t, root, 2024, 1, "example")
	opts := SyncOptions{SinceYear: 2024, EndYear: 2024}
	if _, err := c.Sync(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	kev := filepath.Join(c.dir, "kev.json")
	if err := os.Remove(kev); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command(mkfifo, kev).Run(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := c.ProductVelocity(Product{Vendors: []string{"example"}, Products: []string{"widget"}}, time.Now())
		done <- err
	}()
	// Opening the write end waits until the history query reaches the catalog
	var w *os.File
	opened := make(chan struct{})
	go func() {
		w, err = os.OpenFile(kev, os.O_WRONLY, 0)
		close(opened)
	}()
	select {
	case <-opened:
	case queryErr := <-done:
		if unblock, openErr := os.OpenFile(kev, os.O_RDWR, 0); openErr == nil {
			<-opened
			unblock.Close()
			if w != nil {
				w.Close()
			}
		}
		t.Fatalf("query returned before reading the catalog: %v", queryErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := os.Remove(kev); err != nil {
		t.Fatal(err)
	}
	publishTestYear(t, root, 2024, 1, "other")
	if _, err := c.Sync(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(`{"vulnerabilities":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "CVE index changed during the query") {
		t.Errorf("outdated product history: %v", err)
	}
}
