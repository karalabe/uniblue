// uniblue: blue-team security engine for UniFi networks
// Copyright 2026 Péter Szilágyi. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cve

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/karalabe/uniblue/internal/checks"
)

const (
	// defaultNVDBaseURL hosts NIST's official NVD JSON 2.0 yearly bulk feeds.
	defaultNVDBaseURL = "https://nvd.nist.gov/feeds/json/cve/2.0"

	// defaultKEVURL hosts CISA's Known Exploited Vulnerabilities catalog.
	defaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

	// firstNVDYear is the earliest yearly feed published by NVD.
	firstNVDYear = 2002

	// syncWorkers bounds parallel downloads against NIST's CDN to stay polite.
	syncWorkers = 4

	// shardManifest names the vendors/ file that lists the sorted vendor keys of
	// the compiled index.
	shardManifest = ".uniblue-shards.json"

	// refreshMarker names the cache file that records the current publication
	// and any pending rollback journal.
	refreshMarker = ".uniblue-refresh.json"

	// indexStagePrefix starts the name of each private directory that builds
	// and publishes an index.
	indexStagePrefix = ".uniblue-index-"

	// maxDescriptionLen caps cached English CVE summaries so vendor shards stay
	// compact while retaining readable context for `uniblue cve show`.
	maxDescriptionLen = 600
)

// DefaultCacheDir returns the default on-disk directory for UniBlue's local
// CVE cache (~/.cache/uniblue/cve).
func DefaultCacheDir() string {
	if base, err := os.UserCacheDir(); err == nil && base != "" {
		return filepath.Join(base, "uniblue", "cve")
	}
	return filepath.Join(".", ".uniblue-cve")
}

// SyncOptions tunes how Cache.Sync fetches and compiles upstream feeds.
type SyncOptions struct {
	// SinceYear sets the earliest yearly NVD feed to fetch (defaults to 2002
	// for the entire CVE database).
	SinceYear int

	// EndYear optionally overrides the latest yearly feed (defaults to current year).
	EndYear int

	// Force re-downloads feeds and rebuilds vendor shards even when .meta
	// checksums match the previous sync.
	Force bool

	// Progress receives optional human-readable status updates during sync.
	Progress func(msg string)
}

// SearchOptions filters offline searches over the local CVE cache.
type SearchOptions struct {
	// Vendor restricts the search to a single vendor shard when non-empty.
	Vendor string

	// KEVOnly returns only CVEs present in CISA's Known Exploited Vulnerabilities catalog.
	KEVOnly bool

	// MinSeverity filters out CVEs below this severity level.
	MinSeverity checks.Severity

	// Limit caps the number of returned records (0 means default 50).
	Limit int
}

// Cache manages UniBlue's local NVD JSON 2.0 + CISA KEV vulnerability cache.
type Cache struct {
	// dir is the root cache directory holding feeds/, vendors/, kev.json, and stats.json.
	dir string

	// nvdBaseURL and kevURL are overridable for offline unit tests.
	nvdBaseURL string
	kevURL     string

	// httpClient performs upstream feed downloads with generous timeouts for
	// large yearly archives.
	httpClient *http.Client

	// compressedLimit bounds the size of one yearly archive in bytes.
	compressedLimit int64
	// expandedLimit bounds the decompressed bytes in each pass over a yearly archive.
	expandedLimit int64
	// valueLimit bounds the JSON bytes buffered for one advisory or top-level feed field.
	valueLimit int64
}

// NewCache opens or prepares a local CVE cache at dir.
func NewCache(dir string) *Cache {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultCacheDir()
	}
	return &Cache{
		dir:             dir,
		nvdBaseURL:      defaultNVDBaseURL,
		kevURL:          defaultKEVURL,
		httpClient:      &http.Client{Timeout: 2 * time.Minute},
		compressedLimit: 512 << 20,
		expandedLimit:   2 << 30,
		valueLimit:      16 << 20,
	}
}

// Dir returns the filesystem path of the local CVE cache.
func (c *Cache) Dir() string {
	return c.dir
}

// Stats reads the summary metadata for the local vendor index.
func (c *Cache) Stats() (*CacheStats, error) {
	return readIndex(c, func() (*CacheStats, error) {
		st, _, err := c.readVerifiedIndex()
		return st, err
	})
}

// readVerifiedIndex reads the index stats and verifies the vendor shards, returning the
// shard keys for queries that scan every shard.
func (c *Cache) readVerifiedIndex() (*CacheStats, []string, error) {
	st, err := c.readStats()
	if err != nil {
		return nil, nil, fmt.Errorf("read CVE cache stats (run uniblue cve sync): %w", err)
	}
	shards, err := c.verifyShards(st)
	if err != nil {
		return nil, nil, err
	}
	return st, shards, nil
}

// verifyShards checks that every shard in the manifest exists and that vendors/ holds
// exactly VendorCount shards, and returns their sorted keys. An index without a manifest
// gets only the count check.
func (c *Cache) verifyShards(st *CacheStats) ([]string, error) {
	dir := filepath.Join(c.dir, "vendors")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read CVE vendor index (run uniblue cve sync): %w", err)
		}
		if info, statErr := os.Stat(dir); statErr == nil && !info.IsDir() {
			return nil, fmt.Errorf("CVE vendor index %q is not a directory", dir)
		}
		return nil, err
	}
	actual := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if shard, ok := vendorShardKey(entry); ok {
			actual[shard] = true
		}
	}
	if st.SchemaVersion >= 3 {
		shards, err := c.readShardManifest(st.VendorCount)
		if err != nil {
			return nil, err
		}
		for _, shard := range shards {
			if !actual[shard] {
				return nil, fmt.Errorf("missing CVE vendor shard %q (run uniblue cve sync)", shard)
			}
		}
		if len(actual) == len(shards) {
			return shards, nil
		}
	}
	if len(actual) != st.VendorCount {
		return nil, fmt.Errorf("CVE cache has %d vendor shards, expected %d (run uniblue cve sync)", len(actual), st.VendorCount)
	}
	return slices.Sorted(maps.Keys(actual)), nil
}

// vendorShardKey returns the vendor key of a regular shard file named after a normalized vendor.
func vendorShardKey(entry os.DirEntry) (string, bool) {
	shard, ok := strings.CutSuffix(entry.Name(), ".json.gz")
	return shard, ok && entry.Type().IsRegular() && shard != "" && sanitizeVendor(shard) == shard
}

// readShardManifest reads the vendor keys of the compiled index. It rejects a
// list that is unsorted, repeats a key, or does not hold count keys.
func (c *Cache) readShardManifest(count int) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(c.dir, "vendors", shardManifest))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read CVE shard manifest (run uniblue cve sync): %w", err)
	}
	if err != nil {
		return nil, fmt.Errorf("read CVE shard manifest: %w", err)
	}
	var shards []string
	if err := json.Unmarshal(raw, &shards); err != nil {
		return nil, fmt.Errorf("parse CVE shard manifest (run uniblue cve sync): %w", err)
	}
	if len(shards) != count || !slices.IsSorted(shards) || len(slices.Compact(shards)) != count {
		return nil, errors.New("invalid CVE shard manifest (run uniblue cve sync)")
	}
	return shards, nil
}

// readStats lets Sync reuse verified feed metadata when the vendor index needs rebuilding.
func (c *Cache) readStats() (*CacheStats, error) {
	raw, err := os.ReadFile(filepath.Join(c.dir, "stats.json"))
	if err != nil {
		return nil, err
	}
	var st CacheStats
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse cve stats: %w", err)
	}
	return &st, nil
}

// Sync downloads CISA KEV and all changed NVD JSON 2.0 yearly feeds, then
// compiles a fast vendor-sharded index under <dir>/vendors/.
func (c *Cache) Sync(ctx context.Context, opts SyncOptions) (*CacheStats, error) {
	start := time.Now()
	progress := opts.Progress
	if progress == nil {
		progress = func(string) {}
	}

	endYear := opts.EndYear
	if endYear == 0 {
		endYear = time.Now().UTC().Year()
	} else if endYear < firstNVDYear {
		return nil, fmt.Errorf("invalid end year %d: must be >= %d", endYear, firstNVDYear)
	}

	since := opts.SinceYear
	if since == 0 {
		since = firstNVDYear
	}
	if since < firstNVDYear || since > endYear {
		return nil, fmt.Errorf("invalid since year %d: must be between %d and %d", since, firstNVDYear, endYear)
	}

	feedsDir := filepath.Join(c.dir, "feeds")
	vendorsDir := filepath.Join(c.dir, "vendors")
	if err := os.MkdirAll(feedsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create feeds dir: %w", err)
	}
	if err := os.MkdirAll(vendorsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create vendors dir: %w", err)
	}

	unlock, err := acquireCacheLock(ctx, filepath.Join(c.dir, ".sync.lock"))
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Restore an interrupted publication before deleting staging files or contacting
	// upstream, and rebuild when its marker or journal is unusable
	state, err := c.refreshState()
	if err != nil && !errors.Is(err, errInvalidRefreshMarker) {
		return nil, err
	}
	rebuild := err != nil || state.Rebuild
	if state.JournalSHA != "" {
		files, err := c.readRefreshJournal(state)
		if err != nil {
			return nil, err
		}
		if files == nil {
			rebuild = true
		} else if err := c.restoreRefresh(state, files); err != nil {
			return nil, fmt.Errorf("restore interrupted CVE refresh: %w", err)
		}
	}
	stageName := indexStagePrefix + rand.Text()
	if rebuild {
		// Force a full rebuild and keep readers out until a rebuild publishes
		opts.Force = true
		if err := writeJSONAtomic(filepath.Join(c.dir, refreshMarker), refreshState{Stage: stageName, Rebuild: true}); err != nil {
			return nil, err
		}
	}
	cleanupStaleSyncArtifacts(c.dir, feedsDir, vendorsDir)

	stage := filepath.Join(c.dir, stageName)
	if err := os.Mkdir(stage, 0700); err != nil {
		return nil, err
	}
	defer func() {
		// A failed rollback leaves the journal active, so keep its backups for the next sync
		if state, err := c.refreshState(); err == nil && state.JournalSHA == "" {
			_ = os.RemoveAll(stage)
		}
	}()
	for _, sub := range []string{"feeds", "vendors"} {
		if err := os.Mkdir(filepath.Join(stage, sub), 0o755); err != nil {
			return nil, err
		}
	}

	prevStats, _ := c.readStats()
	prevSHAs := map[string]string{}
	prevMeta := map[string]FeedFileMeta{}
	if prevStats != nil {
		prevSHAs = prevStats.YearSHAs
		prevMeta = prevStats.YearMeta
	}

	// Step 1: Load or fetch the CISA KEV catalog. A schema upgrade recompiles
	// from the local snapshot first; the next regular sync resumes upstream
	// freshness checks, including KEV-only changes.
	migrating := prevStats != nil && prevStats.SchemaVersion != CurrentIndexSchemaVersion && !opts.Force
	kevPath := filepath.Join(c.dir, "kev.json")
	var kevSet map[string]kevEntry
	var kevSHA string
	if migrating {
		kevSet, kevSHA, err = readKEV(kevPath)
	}
	if !migrating || err != nil {
		progress("Fetching CISA KEV catalog...")
		kevSet, kevSHA, err = c.fetchKEV(ctx, filepath.Join(stage, "kev.json"))
		if err != nil {
			return nil, fmt.Errorf("fetch cisa kev: %w", err)
		}
	}
	depletedFeedHint := "; remove the cache directory to rebuild from scratch"
	if !rebuild {
		depletedFeedHint = "; keeping the cached index" + depletedFeedHint
	}
	kevPeak := len(kevSet)
	if prevStats != nil {
		kevPeak = max(kevPeak, prevStats.KEVCount, prevStats.KEVPeak)
		if len(kevSet)*2 < kevPeak {
			return nil, fmt.Errorf("CISA KEV entry count is %d (peak %d)%s", len(kevSet), kevPeak, depletedFeedHint)
		}
	}
	progress(fmt.Sprintf("Loaded %d CISA KEV entries.", len(kevSet)))

	// Step 2: Build the list of yearly feed keys to check and download changed
	// archives concurrently over a bounded channel worker pool.
	years := make([]string, 0, endYear-since+1)
	for y := since; y <= endYear; y++ {
		years = append(years, strconv.Itoa(y))
	}

	jobs := make(chan string)
	results := make(chan feedResult, len(years))
	done := make(chan struct{}, syncWorkers)

	for range syncWorkers {
		go func() {
			defer func() { done <- struct{}{} }()
			for year := range jobs {
				results <- c.syncYearFeed(ctx, filepath.Join(stage, "feeds"), year, prevSHAs[year], prevMeta[year], opts.Force, migrating)
			}
		}()
	}
	go func() {
		for range syncWorkers {
			<-done
		}
		close(results)
	}()
	go func() {
		defer close(jobs)
		for _, y := range years {
			select {
			case <-ctx.Done():
				return
			case jobs <- y:
			}
		}
	}()

	newSHAs := make(map[string]string, len(years))
	newMeta := make(map[string]FeedFileMeta, len(years))
	var feedFiles []string
	var rawBytes int64
	downloaded := 0
	var errs []error

	for res := range results {
		if res.err != nil {
			errs = append(errs, res.err)
			continue
		}
		if res.skipped {
			continue
		}
		newSHAs[res.year] = res.sha
		if res.meta.Size > 0 {
			newMeta[res.year] = res.meta
		}
		feedFiles = append(feedFiles, res.filePath)
		rawBytes += res.size
		if res.changed {
			downloaded++
			progress(fmt.Sprintf("Downloaded nvdcve-2.0-%s.json.gz (%.1f MB)", res.year, float64(res.size)/(1024*1024)))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("sync nvd feeds: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sort.Strings(feedFiles)

	// Skip rebuilding vendor shards only when both NVD feeds and the CISA KEV
	// catalog match the last successful build of the current schema.
	if downloaded == 0 && !opts.Force && !migrating && prevStats != nil &&
		prevStats.KEVSHA != "" && prevStats.KEVSHA == kevSHA &&
		equalFeedSHAs(prevStats.YearSHAs, newSHAs) {
		if _, err := c.verifyShards(prevStats); err == nil {
			// Restore a missing or damaged local catalog even if its upstream digest is unchanged
			if err := os.Rename(filepath.Join(stage, "kev.json"), kevPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			if !maps.Equal(prevStats.YearMeta, newMeta) {
				prevStats.YearMeta = newMeta
				if err := writeJSONAtomic(filepath.Join(c.dir, "stats.json"), prevStats); err != nil {
					return nil, err
				}
			}
			progress("All NVD yearly feeds and CISA KEV catalog are already up to date.")
			return prevStats, nil
		}
	}

	// Step 3: Stream all local yearly .json.gz feeds into hash-partitioned spill
	// buckets and compile vendor-sharded compressed index files.
	progress(fmt.Sprintf("Indexing %d NVD yearly feeds into vendor shards...", len(feedFiles)))
	stats, err := c.buildVendorIndex(ctx, feedFiles, filepath.Join(stage, "vendors"), kevSet, newSHAs, prevStats, depletedFeedHint)
	if err != nil {
		return nil, err
	}
	stats.YearMeta = newMeta
	stats.KEVSHA = kevSHA
	stats.KEVPeak = kevPeak
	stats.RawFeedBytes = rawBytes
	stats.ElapsedMS = time.Since(start).Milliseconds()
	if err := writeJSONAtomic(filepath.Join(stage, "stats.json"), stats); err != nil {
		return nil, err
	}
	if err := c.publishRefresh(ctx, stage, rebuild); err != nil {
		return nil, err
	}
	return stats, nil
}

// refreshState is the content of the refresh marker. Every publication names a new
// stage, so the marker changes even when the publication rolls back.
type refreshState struct {
	// Stage names the staging directory of the latest publication.
	Stage string `json:"stage"`
	// JournalSHA is the rollback journal checksum while live files may be partly
	// replaced. Readers reject the index while it is set.
	JournalSHA string `json:"journal_sha,omitempty"`
	// Rebuild blocks reads until a full rebuild publishes. Sync sets it when the marker
	// or journal is unusable, since the live files may then mix generations.
	Rebuild bool `json:"rebuild,omitempty"`
}

// errInvalidRefreshMarker reports a malformed refresh marker. Sync answers it with a full
// rebuild, while other errors reading the marker fail the sync.
var errInvalidRefreshMarker = errors.New("invalid CVE refresh marker (run uniblue cve sync)")

// refreshState reads and validates the refresh marker. A cache without a marker
// reports the zero state.
func (c *Cache) refreshState() (refreshState, error) {
	var state refreshState
	raw, err := os.ReadFile(filepath.Join(c.dir, refreshMarker))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(raw, &state); err != nil || !strings.HasPrefix(state.Stage, indexStagePrefix) ||
		filepath.Base(state.Stage) != state.Stage || (state.JournalSHA != "" && !isHexSHA256(state.JournalSHA)) {
		return refreshState{}, errInvalidRefreshMarker
	}
	return state, nil
}

// readIndex runs read and rejects its result when a journal is active or the marker
// changes meanwhile, even if that refresh has already finished.
func readIndex[T any](c *Cache, read func() (T, error)) (T, error) {
	var zero T
	before, err := c.refreshState()
	if err != nil {
		return zero, err
	}
	if before.JournalSHA != "" || before.Rebuild {
		return zero, errors.New("CVE refresh is incomplete (run uniblue cve sync)")
	}
	result, readErr := read()
	after, err := c.refreshState()
	if err != nil {
		return zero, err
	}
	if before != after {
		return zero, errors.New("CVE index changed during the query; retry the query")
	}
	return result, readErr
}

// refreshFile is a journal entry for one file that a publication installs or retires.
type refreshFile struct {
	// Path is relative to the cache root.
	Path string `json:"path"`
	// Existed distinguishes files to restore from new files to remove on rollback.
	Existed bool `json:"existed,omitempty"`
	// MoveBackup records that linking the backup failed, so publication moves the live
	// file into the rollback directory instead.
	MoveBackup bool `json:"move_backup,omitempty"`
	// Retire removes the live shard instead of installing a staged file.
	Retire bool `json:"retire,omitempty"`
}

// prepareRefresh journals every file that the stage installs or retires and links the
// live copies into the rollback directory, marking a copy to move there when linking
// fails. It activates the journal in the marker before any live file changes.
func (c *Cache) prepareRefresh(stage string, rebuild bool) ([]refreshFile, refreshState, error) {
	var files []refreshFile
	state := refreshState{Stage: filepath.Base(stage), Rebuild: rebuild}
	backup := filepath.Join(stage, "rollback")
	for _, dir := range []string{"feeds", "vendors"} {
		if err := os.MkdirAll(filepath.Join(backup, dir), 0o700); err != nil {
			return nil, state, err
		}
		entries, err := os.ReadDir(filepath.Join(stage, dir))
		if err != nil {
			return nil, state, err
		}
		for _, e := range entries {
			files = append(files, refreshFile{Path: filepath.Join(dir, e.Name())})
		}
	}
	if _, err := os.Stat(filepath.Join(stage, "kev.json")); err == nil {
		files = append(files, refreshFile{Path: "kev.json"})
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, state, err
	}
	// Retire generated shards that the new index lacks and leave other files alone
	entries, err := os.ReadDir(filepath.Join(c.dir, "vendors"))
	if err != nil {
		return nil, state, err
	}
	for _, e := range entries {
		if _, ok := vendorShardKey(e); !ok {
			continue
		}
		path := filepath.Join("vendors", e.Name())
		if _, err := os.Stat(filepath.Join(stage, path)); errors.Is(err, os.ErrNotExist) {
			files = append(files, refreshFile{Path: path, Retire: true})
		} else if err != nil {
			return nil, state, err
		}
	}
	files = append(files, refreshFile{Path: "stats.json"})
	for i, file := range files {
		live := filepath.Join(c.dir, file.Path)
		info, err := os.Lstat(live)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, state, err
		}
		if !info.Mode().IsRegular() {
			return nil, state, fmt.Errorf("cannot replace non-regular cache file %q", live)
		}
		if err := os.Link(live, filepath.Join(backup, file.Path)); err != nil {
			if errors.Is(err, os.ErrExist) {
				return nil, state, err
			}
			files[i].MoveBackup = true
		}
		files[i].Existed = true
	}
	raw, err := json.Marshal(files)
	if err != nil {
		return nil, state, err
	}
	if err := os.WriteFile(filepath.Join(stage, "journal.json"), raw, 0600); err != nil {
		return nil, state, err
	}
	state.JournalSHA = fmt.Sprintf("%x", sha256.Sum256(raw))
	return files, state, writeJSONAtomic(filepath.Join(c.dir, refreshMarker), state)
}

// publishRefresh moves the staged files into the cache, installing stats.json last.
// On failure it restores the journaled files, and a failed restore leaves the journal
// active for the next sync.
func (c *Cache) publishRefresh(ctx context.Context, stage string, rebuild bool) error {
	files, state, err := c.prepareRefresh(stage, rebuild)
	if err != nil {
		return err
	}
	for _, file := range files {
		if err = ctx.Err(); err != nil {
			break
		}
		live := filepath.Join(c.dir, file.Path)
		if file.MoveBackup {
			if err = os.Rename(live, filepath.Join(stage, "rollback", file.Path)); err != nil {
				break
			}
		}
		if !file.Retire {
			err = os.Rename(filepath.Join(stage, file.Path), live)
		} else if !file.MoveBackup {
			err = os.Remove(live)
		}
		if err != nil {
			break
		}
	}
	if err == nil {
		err = writeJSONAtomic(filepath.Join(c.dir, refreshMarker), refreshState{Stage: state.Stage})
	}
	if err != nil {
		return errors.Join(err, c.restoreRefresh(state, files))
	}
	return nil
}

// readRefreshJournal returns nil files for a missing or damaged journal and an error
// when the file exists but cannot be read.
func (c *Cache) readRefreshJournal(state refreshState) ([]refreshFile, error) {
	stage := filepath.Join(c.dir, state.Stage)
	raw, err := os.ReadFile(filepath.Join(stage, "journal.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != state.JournalSHA {
		return nil, nil
	}
	var files []refreshFile
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil, nil
	}
	for _, file := range files {
		if !filepath.IsLocal(file.Path) {
			return nil, nil
		}
	}
	return files, nil
}

// restoreRefresh puts each journaled file back from its backup, removes files that did not
// exist before, and then clears the journal. It can run again after an interruption, since
// a moved backup is absent only before publication moves it or after a restore moves it back.
func (c *Cache) restoreRefresh(state refreshState, files []refreshFile) error {
	stage := filepath.Join(c.dir, state.Stage)
	for _, file := range files {
		live := filepath.Join(c.dir, file.Path)
		if !file.Existed {
			if err := os.Remove(live); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		backup := filepath.Join(stage, "rollback", file.Path)
		old, err := os.Lstat(backup)
		if errors.Is(err, os.ErrNotExist) && file.MoveBackup {
			if liveInfo, liveErr := os.Lstat(live); liveErr == nil && liveInfo.Mode().IsRegular() {
				continue
			}
		}
		if err != nil {
			return err
		}
		if !old.Mode().IsRegular() {
			return fmt.Errorf("invalid CVE refresh backup %q", backup)
		}
		if file.MoveBackup {
			if err := os.Rename(backup, live); err != nil {
				return err
			}
			continue
		}
		if current, err := os.Lstat(live); err == nil && os.SameFile(current, old) {
			continue
		}
		if err := os.Remove(live); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Link(backup, live); err != nil {
			return err
		}
	}
	state.JournalSHA = ""
	return writeJSONAtomic(filepath.Join(c.dir, refreshMarker), state)
}

// equalFeedSHAs compares feed digests regardless of the case used by the NVD meta file.
func equalFeedSHAs(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || !strings.EqualFold(bv, v) {
			return false
		}
	}
	return true
}

type feedResult struct {
	year     string
	sha      string
	filePath string
	size     int64
	meta     FeedFileMeta
	changed  bool
	skipped  bool
	err      error
}

// syncYearFeed reuses verified archives during migration. Regular refreshes
// also check the upstream checksum before deciding whether to download.
func (c *Cache) syncYearFeed(ctx context.Context, stagedFeeds, year, prevSHA string, prevMeta FeedFileMeta, force, migrating bool) feedResult {
	name := fmt.Sprintf("nvdcve-2.0-%s.json.gz", year)
	out := feedResult{year: year, filePath: filepath.Join(c.dir, "feeds", name)}
	if migrating && c.reuseArchive(ctx, &out, prevSHA, prevSHA, prevMeta) {
		return out
	}

	metaURL := fmt.Sprintf("%s/nvdcve-2.0-%s.meta", c.nvdBaseURL, year)
	sha, status, err := c.fetchMetaSHA(ctx, metaURL)
	if err != nil {
		// Gracefully skip a not-yet-published current/future year ONLY when it
		// has never been synced before (prevSHA == ""). Once a year has been
		// synced, a 404 is treated as a transient error so existing CVEs are
		// never silently dropped from the cache.
		if status == http.StatusNotFound && prevSHA == "" {
			if yNum, parseErr := strconv.Atoi(year); parseErr == nil && yNum >= time.Now().UTC().Year() {
				out.skipped = true
				return out
			}
		}
		out.err = fmt.Errorf("fetch meta %s: %w", year, err)
		return out
	}
	out.sha = sha

	if !force && c.reuseArchive(ctx, &out, sha, prevSHA, prevMeta) {
		return out
	}

	out.filePath = filepath.Join(stagedFeeds, name)
	feedURL := fmt.Sprintf("%s/nvdcve-2.0-%s.json.gz", c.nvdBaseURL, year)
	size, err := c.downloadFeedFile(ctx, feedURL, out.filePath, sha)
	if err != nil {
		out.err = fmt.Errorf("download feed %s: %w", year, err)
		return out
	}
	out.size = size
	if info, statErr := os.Stat(out.filePath); statErr == nil {
		out.meta = FeedFileMeta{Size: info.Size(), ModTimeUnixNano: info.ModTime().UnixNano()}
	}
	out.changed = true
	return out
}

// reuseArchive checks file metadata or verifies the uncompressed checksum
// before reusing an archive. Older caches may lack either piece of metadata.
func (c *Cache) reuseArchive(ctx context.Context, r *feedResult, sha, prevSHA string, prev FeedFileMeta) bool {
	info, err := os.Stat(r.filePath)
	if err != nil || info.Size() == 0 || info.Size() > c.compressedLimit || (sha != "" && !isHexSHA256(sha)) {
		return false
	}
	meta := FeedFileMeta{Size: info.Size(), ModTimeUnixNano: info.ModTime().UnixNano()}
	// Fast path: when expected SHA, previous SHA, and file size/mtime all match,
	// reuse the archive without decompressing. Slow path: stream through feedDigest
	// to verify integrity and compute a missing SHA.
	if sha == "" || !strings.EqualFold(sha, prevSHA) || prev != meta {
		digest, err := c.feedDigest(ctx, r.filePath, sha)
		if err != nil {
			return false
		}
		if sha == "" {
			sha = digest
		}
	}
	r.sha, r.meta, r.size = sha, meta, meta.Size
	return true
}

// kevEntry retains CISA's product identity even when NVD has no matching CPE.
type kevEntry struct {
	// CVEID joins the catalog entry to NVD records.
	CVEID string `json:"cveID"`
	// Vendor names the project or vendor in CISA terminology.
	Vendor string `json:"vendorProject"`
	// Product is CISA's product name for exact offline queries.
	Product string `json:"product"`
	// DateAdded records when CISA first listed the CVE.
	DateAdded string `json:"dateAdded"`
	// Ransomware retains CISA's distinction between known and unknown campaign use.
	Ransomware string `json:"knownRansomwareCampaignUse"`
}

// parseKEV validates the catalog before it can replace a previously usable copy.
func parseKEV(raw []byte) (map[string]kevEntry, string, error) {
	var payload struct {
		Vulnerabilities []kevEntry `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, "", err
	}
	if payload.Vulnerabilities == nil {
		return nil, "", errors.New("missing KEV vulnerabilities array")
	}
	set := make(map[string]kevEntry, len(payload.Vulnerabilities))
	for _, entry := range payload.Vulnerabilities {
		if id := strings.ToUpper(strings.TrimSpace(entry.CVEID)); id != "" {
			set[id] = entry
		}
	}
	return set, fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// readKEV shares the same catalog validation between migration and offline queries.
func readKEV(path string) (map[string]kevEntry, string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	return parseKEV(raw)
}

// fetchKEV publishes the catalog only after its entries decode successfully.
func (c *Cache) fetchKEV(ctx context.Context, dst string) (map[string]kevEntry, string, error) {
	url := c.kevURL
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "UniBlue/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, "", err
	}
	set, sha, err := parseKEV(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid kev json payload: %w", err)
	}
	// A freshness check with the same catalog leaves the cached file untouched.
	if local, err := os.ReadFile(filepath.Join(c.dir, "kev.json")); err == nil && bytes.Equal(local, raw) {
		return set, sha, nil
	}
	if err := writeBytesAtomic(dst, raw, 0o644); err != nil {
		return nil, "", err
	}
	return set, sha, nil
}

// fetchMetaSHA downloads an NVD .meta file and extracts its required sha256 line.
func (c *Cache) fetchMetaSHA(ctx context.Context, metaURL string) (string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "UniBlue/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", resp.StatusCode, fmt.Errorf("HTTP %d from %s", resp.StatusCode, metaURL)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return "", resp.StatusCode, err
	}
	if len(raw) > 4096 {
		return "", resp.StatusCode, errors.New("NVD metadata exceeds 4096 bytes")
	}
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "sha256:") {
			sha := strings.TrimSpace(line[len("sha256:"):])
			if !isHexSHA256(sha) {
				return "", resp.StatusCode, fmt.Errorf("invalid sha256 in %s: expected 64 hexadecimal digits", metaURL)
			}
			return sha, resp.StatusCode, nil
		}
	}
	return "", resp.StatusCode, fmt.Errorf("missing sha256 line in %s", metaURL)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// feedReader charges a feed stream against a byte budget. It allows EOF exactly at
// the limit and checks for cancellation on every read.
type feedReader struct {
	// ctx cancels the stream.
	ctx context.Context
	// r is the underlying stream.
	r io.Reader
	// kind names the budget in size errors.
	kind string
	// used counts the bytes charged to the budget.
	used int64
	// limit is the budget in bytes.
	limit int64
	// err repeats a limit violation on every later read.
	err error
}

// Read reads at most one byte past the budget to detect an overrun and never
// returns that byte.
func (r *feedReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if r.err != nil {
		return 0, r.err
	}
	remaining := r.limit - r.used
	n, err := r.r.Read(p[:min(int64(len(p)), max(remaining, 1))])
	if int64(n) > remaining {
		r.err = fmt.Errorf("%s exceeds %d bytes", r.kind, r.limit)
		return 0, r.err
	}
	r.used += int64(n)
	return n, err
}

// feedDigest computes the SHA256 of a gzipped feed's payload within the size limits,
// rejects a payload that is not a JSON object, and compares any expectedSHA.
func (c *Cache) feedDigest(ctx context.Context, path, expectedSHA string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	gz, err := gzip.NewReader(&feedReader{ctx: ctx, r: f, limit: c.compressedLimit, kind: "compressed NVD feed"})
	if err != nil {
		return "", fmt.Errorf("invalid gzip header: %w", err)
	}
	defer gz.Close()

	var firstByte [1]byte
	h := sha256.New()
	var buf [32 * 1024]byte
	foundNonSpace := false
	payload := &feedReader{ctx: ctx, r: gz, limit: c.expandedLimit, kind: "expanded NVD feed"}
	for {
		n, readErr := payload.Read(buf[:])
		if n > 0 {
			chunk := buf[:n]
			if !foundNonSpace {
				trimmed := bytes.TrimLeft(chunk, " \t\r\n")
				if len(trimmed) > 0 {
					firstByte[0] = trimmed[0]
					foundNonSpace = true
				}
			}
			_, _ = h.Write(chunk)
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return "", fmt.Errorf("read NVD feed: %w", readErr)
		}
	}
	if !foundNonSpace || firstByte[0] != '{' {
		return "", errors.New("feed payload is not a JSON object")
	}
	got := hex.EncodeToString(h.Sum(nil))
	if expectedSHA != "" && !strings.EqualFold(got, expectedSHA) {
		return "", fmt.Errorf("feed sha256 mismatch: got %s, want %s", got, expectedSHA)
	}
	return got, nil
}

// downloadFeedFile streams url into a unique temporary file, validates its gzip
// integrity and SHA256 checksum, and atomically replaces dst only when valid.
func (c *Cache) downloadFeedFile(ctx context.Context, url, dst, expectedSHA string) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "UniBlue/1.0")
	// Ask for the raw archive so the transport cannot decompress it before the size check
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	if resp.ContentLength > c.compressedLimit {
		return 0, fmt.Errorf("compressed NVD feed exceeds %d bytes", c.compressedLimit)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(dst), ".uniblue-cve-sync-"+filepath.Base(dst)+".*.tmp")
	if err != nil {
		return 0, err
	}
	tmp := tmpFile.Name()
	n, copyErr := io.Copy(tmpFile, &feedReader{ctx: ctx, r: resp.Body, limit: c.compressedLimit, kind: "compressed NVD feed"})
	closeErr := tmpFile.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		return 0, errors.Join(copyErr, closeErr)
	}
	if _, err := c.feedDigest(ctx, tmp, expectedSHA); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("validate downloaded feed %s: %w", url, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return n, nil
}

// cleanupStaleSyncArtifacts removes UniBlue-owned temporary spill directories
// and partial staging files left behind by an earlier interrupted or OOM-killed
// sync while leaving unrelated operator files in the cache directory untouched.
func cleanupStaleSyncArtifacts(cacheDir, feedsDir, vendorsDir string) {
	for _, dir := range []string{cacheDir, feedsDir, vendorsDir} {
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			name := entry.Name()
			path := filepath.Join(dir, name)
			if dir == cacheDir && entry.IsDir() && strings.HasPrefix(name, indexStagePrefix) {
				_ = os.RemoveAll(path)
				continue
			}
			// Older builds used a generic ".index-" directory prefix; only
			// remove recognized spill bucket regular files and the now-empty
			// directory rather than recursively deleting unknown contents.
			if dir == cacheDir && entry.IsDir() && strings.HasPrefix(name, ".index-") {
				children, _ := os.ReadDir(path)
				removed := false
				for _, child := range children {
					if match, _ := filepath.Match("bucket-[0-9][0-9].ndjson", child.Name()); match && child.Type().IsRegular() {
						if os.Remove(filepath.Join(path, child.Name())) == nil {
							removed = true
						}
					}
				}
				if removed {
					_ = os.Remove(path)
				}
				continue
			}
			legacyFeed, _ := filepath.Match("nvdcve-2.0-[0-9][0-9][0-9][0-9].json.gz.*.tmp", name)
			if !entry.IsDir() && ((strings.HasPrefix(name, ".uniblue-cve-sync-") && strings.HasSuffix(name, ".tmp")) || (dir == feedsDir && legacyFeed)) {
				_ = os.Remove(path)
			}
		}
	}
}

// buildVendorIndex streams all yearly NVD .json.gz feeds one CVE at a time into
// hash-partitioned temporary spill buckets on disk, then compiles each bucket
// into compact gzipped vendor shard files under vendorsDir. Partitioning by
// sanitized shard key across 64 buckets avoids vendor filename collisions and
// keeps working memory bounded on the full 400k+ NVD dataset.
func (c *Cache) buildVendorIndex(ctx context.Context, feedFiles []string, vendorsDir string, kevSet map[string]kevEntry, yearSHAs map[string]string, prev *CacheStats, depletedFeedHint string) (*CacheStats, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	const numBuckets = 64
	tmpDir, err := os.MkdirTemp(c.dir, ".uniblue-index-*")
	if err != nil {
		return nil, fmt.Errorf("create temp index dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	type spillBucket struct {
		path string
		file *os.File
		buf  *bufio.Writer
		enc  *json.Encoder
	}
	type spillEntry struct {
		Shard  string `json:"s"`
		Record Record `json:"r"`
	}

	buckets := make([]*spillBucket, numBuckets)
	closeBuckets := func() {
		for _, b := range buckets {
			if b != nil {
				if b.buf != nil {
					_ = b.buf.Flush()
				}
				if b.file != nil {
					_ = b.file.Close()
				}
				b.file = nil
				b.buf = nil
			}
		}
	}
	defer closeBuckets()

	for i := range buckets {
		bp := filepath.Join(tmpDir, fmt.Sprintf("bucket-%02d.ndjson", i))
		f, err := os.Create(bp)
		if err != nil {
			return nil, fmt.Errorf("create spill bucket: %w", err)
		}
		bw := bufio.NewWriterSize(f, 32*1024)
		buckets[i] = &spillBucket{
			path: bp,
			file: f,
			buf:  bw,
			enc:  json.NewEncoder(bw),
		}
	}

	shardBucket := func(shardKey string) int {
		h := fnv.New32a()
		_, _ = h.Write([]byte(shardKey))
		return int(h.Sum32() % numBuckets)
	}

	// Pass 1: Stream each yearly feed one CVE record at a time into spill buckets
	// keyed by sanitized vendor shard name so colliding vendor tokens merge cleanly.
	totalCVEs := 0
	indexedCPECVEs := 0
	coverage := make(map[string]YearCoverageStats)
	feedCounts := make(map[string]int, len(feedFiles))
	feedMatchable := make(map[string]int, len(feedFiles))
	for _, path := range feedFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		total, withCPE, err := c.streamNVDFeed(ctx, path, kevSet, coverage, func(vendor string, rec Record) error {
			shardKey := sanitizeVendor(vendor)
			b := buckets[shardBucket(shardKey)]
			return b.enc.Encode(spillEntry{Shard: shardKey, Record: rec})
		})
		if err != nil {
			return nil, err
		}
		year := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(path), "nvdcve-2.0-"), ".json.gz")
		feedCounts[year] = total
		feedMatchable[year] = withCPE
		totalCVEs += total
		indexedCPECVEs += withCPE
	}
	for _, b := range buckets {
		if err := b.buf.Flush(); err != nil {
			return nil, err
		}
		if err := b.file.Close(); err != nil {
			return nil, err
		}
		b.file = nil
		b.buf = nil
	}
	stats := &CacheStats{
		SchemaVersion: CurrentIndexSchemaVersion, YearSHAs: yearSHAs, YearCoverage: coverage,
		FeedCounts: feedCounts, FeedMatchable: feedMatchable, TotalCVEs: totalCVEs,
		IndexedCPECVEs: indexedCPECVEs, KEVCount: len(kevSet),
	}
	if err := c.checkFeedCounts(ctx, stats, prev, depletedFeedHint); err != nil {
		return nil, err
	}

	// Pass 2: Load one bucket at a time, group/dedup/sort by sanitized shard key,
	// and atomically write each vendor's compressed shard file.
	built := make(map[string]bool)
	var indexBytes int64
	for _, b := range buckets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.Open(b.path)
		if err != nil {
			return nil, err
		}
		byShard := make(map[string]map[string]Record, 128)
		bucketRecs := 0
		dec := json.NewDecoder(bufio.NewReaderSize(f, 64*1024))
		for {
			var se spillEntry
			err := dec.Decode(&se)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("decode spill bucket: %w", err)
			}
			bucketRecs++
			recMap := byShard[se.Shard]
			if recMap == nil {
				recMap = make(map[string]Record, 4)
				byShard[se.Shard] = recMap
			}
			if prev, dup := recMap[se.Record.ID]; dup {
				// Merge CPE match entries when distinct raw vendor spellings map to
				// the same sanitized shard file for the same CVE.
				prev.Matches = append(prev.Matches, se.Record.Matches...)
				prev.NeedsContext = prev.NeedsContext || se.Record.NeedsContext
				if se.Record.KEV {
					prev.KEV = true
				}
				if se.Record.CVSS > prev.CVSS {
					prev.CVSS = se.Record.CVSS
				}
				if se.Record.Severity > prev.Severity {
					prev.Severity = se.Record.Severity
				}
				recMap[se.Record.ID] = prev
			} else {
				recMap[se.Record.ID] = se.Record
			}
		}
		_ = f.Close()
		_ = os.Remove(b.path)

		if len(byShard) == 0 {
			continue
		}
		for shard := range byShard {
			built[shard] = true
		}

		type vendorJob struct {
			shard string
			recs  []Record
		}
		type writeRes struct {
			size int64
			err  error
		}

		writeCtx, cancelWrite := context.WithCancel(ctx)
		// Cap concurrent gzip shard writers at 2 to overlap compression with disk
		// I/O without spiking working memory across large vendor shards.
		writeWorkers := 2
		if len(byShard) < writeWorkers {
			writeWorkers = len(byShard)
		}
		writeJobs := make(chan vendorJob, writeWorkers)
		writeResults := make(chan writeRes, writeWorkers)

		var writeWG sync.WaitGroup
		for range writeWorkers {
			writeWG.Add(1)
			go func() {
				defer writeWG.Done()
				for vj := range writeJobs {
					if writeCtx.Err() != nil {
						return
					}
					sort.Slice(vj.recs, func(i, j int) bool {
						if vj.recs[i].KEV != vj.recs[j].KEV {
							return vj.recs[i].KEV
						}
						if vj.recs[i].Severity != vj.recs[j].Severity {
							return vj.recs[i].Severity > vj.recs[j].Severity
						}
						return vj.recs[i].ID > vj.recs[j].ID
					})
					shardPath := filepath.Join(vendorsDir, vj.shard+".json.gz")
					sz, err := writeGzipJSONAtomic(shardPath, vj.recs)
					select {
					case writeResults <- writeRes{size: sz, err: err}:
					case <-writeCtx.Done():
						return
					}
				}
			}()
		}
		writeProdDone := make(chan struct{})
		go func() {
			defer close(writeProdDone)
			defer close(writeJobs)
			for shard, recMap := range byShard {
				recs := make([]Record, 0, len(recMap))
				for _, r := range recMap {
					recs = append(recs, r)
				}
				delete(byShard, shard)
				select {
				case <-writeCtx.Done():
					return
				case writeJobs <- vendorJob{shard: shard, recs: recs}:
				}
			}
		}()
		go func() {
			writeWG.Wait()
			<-writeProdDone
			close(writeResults)
		}()

		var writeErr error
		for wr := range writeResults {
			if wr.err != nil {
				if writeErr == nil {
					writeErr = wr.err
					cancelWrite()
				}
				continue
			}
			indexBytes += wr.size
		}
		cancelWrite()
		byShard = nil
		// Trigger a GC after large buckets so old heap allocations become eligible
		// for reuse before subsequent buckets allocate.
		if bucketRecs > 500 {
			runtime.GC()
		}
		if writeErr != nil {
			return nil, writeErr
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	if err := writeJSONAtomic(filepath.Join(vendorsDir, shardManifest), slices.Sorted(maps.Keys(built))); err != nil {
		return nil, err
	}
	stats.IndexBytes = indexBytes
	stats.VendorCount = len(built)
	stats.SyncedAt = time.Now().UTC()
	return stats, nil
}

// checkFeedCounts rejects a yearly archive whose total or matchable count falls below half
// its peak, and an index that loses every advisory. It records the peaks in st, keeping
// those of years outside this sync's range.
func (c *Cache) checkFeedCounts(ctx context.Context, st, prev *CacheStats, depletedFeedHint string) error {
	if prev == nil {
		prev = new(CacheStats)
	}
	st.FeedPeaks = make(map[string]YearCoverageStats, len(st.FeedCounts))
	maps.Copy(st.FeedPeaks, prev.FeedPeaks)
	for year, count := range prev.FeedCounts {
		peak := st.FeedPeaks[year]
		st.FeedPeaks[year] = YearCoverageStats{Total: max(count, peak.Total), WithCPE: max(prev.FeedMatchable[year], peak.WithCPE)}
	}
	for year, count := range st.FeedCounts {
		peak := st.FeedPeaks[year]
		_, knownPeak := prev.FeedPeaks[year]
		_, hasTotal := prev.FeedCounts[year]
		_, hasMatchable := prev.FeedMatchable[year]
		sha := prev.YearSHAs[year]
		if !knownPeak && (!hasTotal || !hasMatchable) && sha != "" && !strings.EqualFold(sha, st.YearSHAs[year]) {
			// Stats without per-archive counts total the whole index, so recount the year
			// from its previous archive when that archive still verifies
			path := filepath.Join(c.dir, "feeds", fmt.Sprintf("nvdcve-2.0-%s.json.gz", year))
			if _, err := c.feedDigest(ctx, path, sha); err == nil {
				peak.Total, peak.WithCPE, err = c.streamNVDFeed(ctx, path, nil, nil, nil)
				if err != nil {
					return err
				}
			} else if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if count*2 < peak.Total {
			return fmt.Errorf("NVD feed %s advisory count is %d (peak %d)%s", year, count, peak.Total, depletedFeedHint)
		}
		matchable := st.FeedMatchable[year]
		if matchable*2 < peak.WithCPE {
			return fmt.Errorf("NVD feed %s matchable advisory count is %d (peak %d)%s", year, matchable, peak.WithCPE, depletedFeedHint)
		}
		st.FeedPeaks[year] = YearCoverageStats{Total: max(count, peak.Total), WithCPE: max(matchable, peak.WithCPE)}
	}
	if prev.TotalCVEs > 0 && st.TotalCVEs == 0 {
		return errors.New("NVD feeds contain no advisories" + depletedFeedHint)
	}
	return nil
}

// streamNVDFeed streams a single nvdcve-2.0-<year>.json.gz archive one
// vulnerability item at a time and returns the accepted and matchable advisory
// counts. A nil coverage or emit skips that output.
func (c *Cache) streamNVDFeed(ctx context.Context, path string, kevSet map[string]kevEntry, coverage map[string]YearCoverageStats, emit func(vendor string, rec Record) error) (int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(&feedReader{ctx: ctx, r: f, limit: c.compressedLimit, kind: "compressed NVD feed"})
	if err != nil {
		return 0, 0, fmt.Errorf("gunzip %s: %w", path, err)
	}
	defer gz.Close()

	payload := &feedReader{ctx: ctx, r: gz, limit: c.expandedLimit, kind: "expanded NVD feed"}
	value := &feedReader{ctx: ctx, r: payload, limit: c.valueLimit, kind: "NVD feed value"}
	dec := json.NewDecoder(value)
	// Charge bytes already buffered by the decoder to the next field or advisory
	more := func() bool {
		value.used = payload.used - dec.InputOffset()
		return dec.More()
	}
	tok, err := dec.Token()
	if err != nil {
		return 0, 0, fmt.Errorf("decode %s: %w", path, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return 0, 0, fmt.Errorf("decode %s: expected JSON object", path)
	}

	total := 0
	withCPE := 0
	foundVulns := false

	for more() {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		keyTok, err := dec.Token()
		if err != nil {
			return 0, 0, fmt.Errorf("decode %s key: %w", path, err)
		}
		key, _ := keyTok.(string)
		if key != "vulnerabilities" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return 0, 0, fmt.Errorf("decode %s skip %q: %w", path, key, err)
			}
			continue
		}
		foundVulns = true
		arrTok, err := dec.Token()
		if err != nil {
			return 0, 0, fmt.Errorf("decode %s vulnerabilities: %w", path, err)
		}
		if delim, ok := arrTok.(json.Delim); !ok || delim != '[' {
			return 0, 0, fmt.Errorf("decode %s vulnerabilities: expected array", path)
		}
		for more() {
			if err := ctx.Err(); err != nil {
				return 0, 0, err
			}
			var item struct {
				CVE nvdCVE `json:"cve"`
			}
			if err := dec.Decode(&item); err != nil {
				return 0, 0, fmt.Errorf("decode %s item: %w", path, err)
			}
			c := item.CVE
			if strings.EqualFold(c.VulnStatus, "Rejected") || c.ID == "" {
				continue
			}
			total++

			vendorMatches := extractVendorMatches(c.Configurations)
			maps.DeleteFunc(vendorMatches, func(vendor string, _ []CPEMatch) bool { return sanitizeVendor(vendor) == "" })
			if coverage != nil && len(c.Published) >= 10 {
				year := c.Published[:4]
				count := coverage[year]
				count.Total++
				if len(vendorMatches) > 0 {
					count.WithCPE++
				}
				coverage[year] = count
			}
			if len(vendorMatches) == 0 {
				continue
			}
			withCPE++
			if emit == nil {
				continue
			}
			rec := c.record(kevSet)
			if len(rec.Description) > maxDescriptionLen {
				rec.Description = rec.Description[:maxDescriptionLen-3] + "..."
			}
			for vendor, matches := range vendorMatches {
				rec.Matches = matches
				rec.NeedsContext = slices.ContainsFunc(matches, func(m CPEMatch) bool { return m.NeedsContext })
				if err := emit(vendor, rec); err != nil {
					return 0, 0, err
				}
			}
		}
		// Consume closing ']'.
		if _, err := dec.Token(); err != nil {
			return 0, 0, fmt.Errorf("decode %s close array: %w", path, err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return 0, 0, fmt.Errorf("decode %s close object: %w", path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return 0, 0, fmt.Errorf("decode %s: %w", path, err)
		}
		return 0, 0, fmt.Errorf("decode %s: unexpected data after feed", path)
	}
	if !foundVulns {
		return 0, 0, fmt.Errorf("decode %s: missing vulnerabilities array", path)
	}
	return total, withCPE, nil
}

// LookupVendor loads all cached CVE Records for a single normalized vendor token.
// A vendor missing from the index has no records, while a listed vendor whose
// shard is missing reports an error.
func (c *Cache) LookupVendor(vendor string) ([]Record, error) {
	return readIndex(c, func() ([]Record, error) { return c.lookupVendor(vendor) })
}

// lookupVendor implements LookupVendor for callers already inside readIndex.
func (c *Cache) lookupVendor(vendor string) ([]Record, error) {
	safe := sanitizeVendor(vendor)
	if safe == "" {
		return nil, nil
	}
	shardPath := filepath.Join(c.dir, "vendors", safe+".json.gz")
	f, err := os.Open(shardPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st, err := c.readStats()
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			if err != nil {
				return nil, err
			}
			if st.SchemaVersion < 3 {
				_, err := c.verifyShards(st)
				return nil, err
			}
			shards, err := c.readShardManifest(st.VendorCount)
			if err != nil {
				return nil, err
			}
			if _, expected := slices.BinarySearch(shards, safe); expected {
				return nil, fmt.Errorf("missing CVE vendor shard %q (run uniblue cve sync)", safe)
			}
			return nil, nil
		}
		return nil, fmt.Errorf("open vendor shard %q: %w", vendor, err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("gunzip vendor shard %q: %w", vendor, err)
	}
	defer gz.Close()

	var recs []Record
	if err := json.NewDecoder(gz).Decode(&recs); err != nil {
		return nil, fmt.Errorf("decode vendor shard %q: %w", vendor, err)
	}
	return recs, nil
}

// openSSHClientScope looks for the affected component rather than a reference to
// an arbitrary SSH client connecting to a vulnerable service.
var openSSHClientScope = regexp.MustCompile(
	`(?:^(?:openssh )?|\b(?:in|affects) (?:the )?)(?:ssh-agent|ssh-add|ssh-keygen|scp|(?:ssh|sftp) client)\b|` +
		`\b(?:ssh|ssh-agent|ssh-add|ssh-keygen|scp|sftp|(?:ssh |scp |sftp |the )client) (?:in|for) openssh\b|` +
		`\b(?:on the client[- ]side|the client[- ]side in|in the client|downloaded by scp)\b`)

// clientOnlyOpenSSH reports whether an advisory identifies a client component.
// Truncated descriptions and those mentioning a server need individual review
// to distinguish a hostile peer from a vulnerable listener.
func clientOnlyOpenSSH(rec Record) bool {
	d := strings.ToLower(rec.Description)
	if strings.Contains(d, "sshd") || strings.Contains(d, "server-side") || strings.Contains(d, "server side") {
		return false
	}
	// These descriptions identify the server as the client's peer or, for X11,
	// the local display server. The affected component runs on the client.
	switch rec.ID {
	case "CVE-2000-1169", "CVE-2004-0175", "CVE-2014-2653", "CVE-2016-0777", "CVE-2016-0778",
		"CVE-2016-1908", "CVE-2018-20685", "CVE-2019-6109", "CVE-2019-6110", "CVE-2019-6111", "CVE-2020-12062", "CVE-2020-14145",
		"CVE-2025-26465", "CVE-2026-35386", "CVE-2026-59995", "CVE-2026-60002", "CVE-2026-106552":
		return true
	}
	return !strings.Contains(d, "server") && !strings.HasSuffix(d, "...") && openSSHClientScope.MatchString(d)
}

// MatchProducts evaluates a slice of detected LAN/UniFi Products against the
// local vendor shards and retains the evidence for each match.
func (c *Cache) MatchProducts(products []Product, opts MatchOptions) ([]Match, error) {
	return readIndex(c, func() ([]Match, error) { return c.matchProducts(products, opts) })
}

// matchProducts implements MatchProducts inside readIndex.
func (c *Cache) matchProducts(products []Product, opts MatchOptions) ([]Match, error) {
	// Load each referenced vendor shard once and reuse it across all products.
	loaded := make(map[string][]Record)
	aliasBranches := make(map[string]map[string][]CPEMatch)
	for _, p := range products {
		for _, v := range p.Vendors {
			key := sanitizeVendor(v)
			if _, ok := loaded[key]; !ok {
				recs, err := c.lookupVendor(key)
				if err != nil {
					return nil, err
				}
				loaded[key] = recs
			}
			if len(p.Vendors) > 1 && aliasBranches[key] == nil {
				aliasBranches[key] = make(map[string][]CPEMatch, len(loaded[key]))
				for _, rec := range loaded[key] {
					aliasBranches[key][rec.ID] = rec.Matches
				}
			}
		}
	}

	var matches []Match
	seenIdx := make(map[string]int)
	exactByHostLabelCVE := make(map[string]struct{})

	for _, prod := range products {
		hostKey := productHostKey(prod)
		labelKey := strings.ToLower(strings.TrimSpace(prod.Label))
		verKey := strings.ToLower(strings.TrimSpace(prod.Version))
		listener := len(prod.Ports) > 0 || prod.Source == "ssh-banner" || prod.Source == "nerva-cpe"
		for _, vendor := range prod.Vendors {
			recs := loaded[sanitizeVendor(vendor)]
			for _, rec := range recs {
				if !rec.KEV && rec.Severity < opts.MinSeverity {
					continue
				}
				var best Match

				for _, cpe := range rec.Matches {
					if !strings.EqualFold(vendor, cpe.Vendor) || !matchesAnyPattern(prod.Products, cpe.Product) {
						continue
					}
					// Unbounded wildcard CPEs carry no version evidence; skip them for
					// known versions unless the CVE is in CISA KEV.
					if verKey != "" && !rec.KEV && !cpe.Bounded() {
						continue
					}
					ok, conf := matchesRange(prod.Version, cpe, prod.Source == "unifi-firmware" || isUniFiFirmwareCPE(cpe))
					if !ok {
						continue
					}
					// NVD shares one product between sshd and the client tools. A
					// listener identifies the server even on a nonstandard port.
					clientOnly := listener && strings.EqualFold(cpe.Vendor, "openbsd") &&
						strings.EqualFold(cpe.Product, "openssh") && clientOnlyOpenSSH(rec)
					cpe.NeedsContext = cpe.NeedsContext || clientOnly
					if cpe.NeedsContext && conf == ConfidenceExact {
						conf = ConfidencePotential
					} else if prod.VersionAmbiguous && conf == ConfidenceExact {
						conf = ConfidenceVersionAmbiguous
					}
					m := Match{Record: rec, Product: prod, Confidence: conf, MatchedCPE: cpe, ClientOnly: clientOnly}
					if m.preferredTo(best) {
						best = m
					}
				}
				if best.Confidence == "" {
					continue
				}
				// A later vulnerable branch can live in a different vendor shard for the same product
				best.Record.Matches = slices.Clip(best.Record.Matches)
				for _, alias := range prod.Vendors {
					if strings.EqualFold(alias, vendor) {
						continue
					}
					for _, branch := range aliasBranches[sanitizeVendor(alias)][rec.ID] {
						if best.matchesCPEProduct(branch) {
							best.Record.Matches = append(best.Record.Matches, branch)
						}
					}
				}
				if fix := best.MatchedCPE.EndExcl; fix != "" && !best.ClientOnly && !prod.VersionAmbiguous && !best.affectsRelease(fix) {
					best.FixedVersion = fix
				}

				// Deduplicate by (host, product label, product version, CVE ID)
				// so shared CVEs across distinct products or versions on one host
				// each retain their KEV flag and upgrade advice, while duplicate
				// vendor-alias hits for the same product and version collapse.
				cveID := strings.ToUpper(strings.TrimSpace(rec.ID))
				dedupKey := fmt.Sprintf("%s|%s|%s|%s", hostKey, labelKey, verKey, cveID)
				if best.Confidence == ConfidenceExact && verKey != "" {
					exactByHostLabelCVE[fmt.Sprintf("%s|%s|%s", hostKey, labelKey, cveID)] = struct{}{}
				}
				if idx, exists := seenIdx[dedupKey]; exists {
					if best.preferredTo(matches[idx]) {
						matches[idx] = best
					}
					continue
				}
				seenIdx[dedupKey] = len(matches)
				matches = append(matches, best)
			}
		}
	}

	// Suppress versionless Potential hits when a concrete versioned product with
	// the same host and label already matched the same CVE with Exact confidence.
	if len(exactByHostLabelCVE) > 0 {
		filtered := matches[:0]
		for _, m := range matches {
			if m.Confidence == ConfidencePotential && len(m.Product.Ports) == 0 && strings.TrimSpace(m.Product.Version) == "" {
				k := fmt.Sprintf("%s|%s|%s",
					productHostKey(m.Product),
					strings.ToLower(strings.TrimSpace(m.Product.Label)),
					strings.ToUpper(strings.TrimSpace(m.Record.ID)),
				)
				if _, covered := exactByHostLabelCVE[k]; covered {
					continue
				}
			}
			filtered = append(filtered, m)
		}
		matches = filtered
	}

	// Sort matches so actionable items surface first: Exact before Potential,
	// KEV before non-KEV, WAN-exposed before LAN-only, then highest CVSS/newest CVE.
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].Confidence != matches[j].Confidence {
			return matches[i].Confidence.rank() > matches[j].Confidence.rank()
		}
		if matches[i].Record.KEV != matches[j].Record.KEV {
			return matches[i].Record.KEV
		}
		if matches[i].Product.WANExposed != matches[j].Product.WANExposed {
			return matches[i].Product.WANExposed
		}
		if matches[i].Record.Severity != matches[j].Record.Severity {
			return matches[i].Record.Severity > matches[j].Record.Severity
		}
		if matches[i].Record.CVSS != matches[j].Record.CVSS {
			return matches[i].Record.CVSS > matches[j].Record.CVSS
		}
		return matches[i].Record.ID > matches[j].Record.ID
	})
	return matches, nil
}

// LookupCVE locates a single CVE by its exact ID in the local cache.
// It first reads the corresponding yearly feed (feeds/nvdcve-2.0-<year>.json.gz)
// directly for sub-second lookup with the full untruncated description, and
// falls back to scanning vendor shards if raw feeds are unavailable.
func (c *Cache) LookupCVE(ctx context.Context, cveID string) (*Record, error) {
	return readIndex(c, func() (*Record, error) { return c.lookupCVE(ctx, cveID) })
}

// lookupCVE implements LookupCVE inside readIndex.
func (c *Cache) lookupCVE(ctx context.Context, cveID string) (*Record, error) {
	want := strings.ToUpper(strings.TrimSpace(cveID))
	if want == "" {
		return nil, errors.New("cve id is required")
	}

	// Fast path: extract the 4-digit year from "CVE-YYYY-NNNN" and scan just
	// that one yearly gzipped NVD feed instead of opening 36k vendor shards.
	if parts := strings.Split(want, "-"); len(parts) == 3 && parts[0] == "CVE" && len(parts[1]) == 4 {
		feedPath := filepath.Join(c.dir, "feeds", fmt.Sprintf("nvdcve-2.0-%s.json.gz", parts[1]))
		if rec, ok, err := c.lookupCVEInFeed(feedPath, want); err == nil && ok {
			return rec, nil
		}
	}

	_, shardNames, err := c.readVerifiedIndex()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan string)
	results := make(chan Record, syncWorkers*2)
	done := make(chan struct{}, syncWorkers*2)

	for range syncWorkers * 2 {
		go func() {
			defer func() { done <- struct{}{} }()
			for vendor := range jobs {
				if ctx.Err() != nil {
					return
				}
				recs, err := c.lookupVendor(vendor)
				if err != nil {
					cancel(err)
					return
				}
				for _, r := range recs {
					if strings.EqualFold(r.ID, want) {
						results <- r
						break
					}
				}
			}
		}()
	}
	go func() {
		for range syncWorkers * 2 {
			<-done
		}
		close(results)
	}()
	go func() {
		defer close(jobs)
		for _, v := range shardNames {
			select {
			case <-ctx.Done():
				return
			case jobs <- v:
			}
		}
	}()

	var combined *Record
	for r := range results {
		if combined == nil {
			copyRec := r
			combined = &copyRec
			continue
		}
		combined.Matches = append(combined.Matches, r.Matches...)
		combined.NeedsContext = combined.NeedsContext || r.NeedsContext
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	if combined == nil {
		return nil, fmt.Errorf("%s not found in local CVE cache", want)
	}
	return combined, nil
}

// lookupCVEInFeed reads one yearly NVD .json.gz archive to locate a single CVE
// ID with its complete, untruncated English description and all CPE matches.
func (c *Cache) lookupCVEInFeed(feedPath, wantID string) (*Record, bool, error) {
	f, err := os.Open(feedPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, false, err
	}
	defer gz.Close()

	var feed nvdFeedFile
	if err := json.NewDecoder(gz).Decode(&feed); err != nil {
		return nil, false, err
	}

	kevSet, _, err := readKEV(filepath.Join(c.dir, "kev.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	for _, item := range feed.Vulnerabilities {
		if !strings.EqualFold(item.CVE.ID, wantID) {
			continue
		}
		rec := item.CVE.record(kevSet)
		vendorMatches := extractVendorMatches(item.CVE.Configurations)
		var allMatches []CPEMatch
		for _, list := range vendorMatches {
			allMatches = append(allMatches, list...)
		}
		sort.Slice(allMatches, func(i, j int) bool {
			if allMatches[i].Vendor != allMatches[j].Vendor {
				return allMatches[i].Vendor < allMatches[j].Vendor
			}
			return allMatches[i].Product < allMatches[j].Product
		})

		rec.Matches = allMatches
		rec.NeedsContext = slices.ContainsFunc(allMatches, func(m CPEMatch) bool { return m.NeedsContext })
		return &rec, true, nil
	}
	return nil, false, nil
}

// Search scans the local CVE cache offline (either one vendor shard or all
// shards concurrently via a channel worker pool) for records matching query.
func (c *Cache) Search(ctx context.Context, query string, opts SearchOptions) ([]Record, error) {
	return readIndex(c, func() ([]Record, error) { return c.search(ctx, query, opts) })
}

// search implements Search inside readIndex.
func (c *Cache) search(ctx context.Context, query string, opts SearchOptions) ([]Record, error) {
	_, shardNames, err := c.readVerifiedIndex()
	if err != nil {
		return nil, err
	}
	if opts.Limit <= 0 {
		opts.Limit = 50
	}
	needle := strings.ToLower(strings.TrimSpace(query))

	// Fast path: if the caller narrowed to one vendor, read only that shard and
	// enforce the same sort order and result limit as full-cache search.
	if opts.Vendor != "" {
		recs, err := c.lookupVendor(opts.Vendor)
		if err != nil {
			return nil, err
		}
		matched := filterRecords(recs, needle, opts)
		sortRecords(matched)
		if len(matched) > opts.Limit {
			matched = matched[:opts.Limit]
		}
		return matched, nil
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	jobs := make(chan string)
	results := make(chan []Record, syncWorkers*2)
	done := make(chan struct{}, syncWorkers*2)

	for range syncWorkers * 2 {
		go func() {
			defer func() { done <- struct{}{} }()
			for vendor := range jobs {
				if ctx.Err() != nil {
					return
				}
				recs, err := c.lookupVendor(vendor)
				if err != nil {
					cancel(err)
					return
				}
				if matched := filterRecords(recs, needle, opts); len(matched) > 0 {
					results <- matched
				}
			}
		}()
	}
	go func() {
		for range syncWorkers * 2 {
			<-done
		}
		close(results)
	}()
	go func() {
		defer close(jobs)
		for _, v := range shardNames {
			select {
			case <-ctx.Done():
				return
			case jobs <- v:
			}
		}
	}()

	seen := make(map[string]struct{})
	var all []Record
	for batch := range results {
		for _, r := range batch {
			if _, dup := seen[r.ID]; dup {
				continue
			}
			seen[r.ID] = struct{}{}
			all = append(all, r)
		}
	}
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}

	sortRecords(all)
	if len(all) > opts.Limit {
		all = all[:opts.Limit]
	}
	return all, nil
}

// sortRecords orders CVE records by active exploitation (KEV), severity, CVSS,
// and newest CVE ID.
func sortRecords(recs []Record) {
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].KEV != recs[j].KEV {
			return recs[i].KEV
		}
		if recs[i].Severity != recs[j].Severity {
			return recs[i].Severity > recs[j].Severity
		}
		if recs[i].CVSS != recs[j].CVSS {
			return recs[i].CVSS > recs[j].CVSS
		}
		return recs[i].ID > recs[j].ID
	})
}

// filterRecords applies SearchOptions and substring matching against a vendor shard.
func filterRecords(recs []Record, needle string, opts SearchOptions) []Record {
	var out []Record
	for _, r := range recs {
		if opts.KEVOnly && !r.KEV {
			continue
		}
		if r.Severity < opts.MinSeverity {
			continue
		}
		if needle != "" && !recordMatchesQuery(r, needle) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// recordMatchesQuery performs case-insensitive substring matching across CVE ID,
// description, and CPE vendor/product names.
func recordMatchesQuery(r Record, needle string) bool {
	if strings.Contains(strings.ToLower(r.ID), needle) {
		return true
	}
	if strings.Contains(strings.ToLower(r.Description), needle) {
		return true
	}
	for _, m := range r.Matches {
		if strings.Contains(m.Vendor, needle) || strings.Contains(m.Product, needle) {
			return true
		}
	}
	return false
}

// matchesAnyPattern checks whether cpeProduct matches any configured product
// pattern. Patterns without "*" require exact equality (preventing loose
// collisions like "nginx" matching "nginx_unit"); patterns containing "*"
// match wildcard globs (such as "*laserjet*m404*").
func matchesAnyPattern(patterns []string, cpeProduct string) bool {
	cpeProduct = strings.ToLower(strings.TrimSpace(cpeProduct))
	if cpeProduct == "" {
		return false
	}
	for _, pat := range patterns {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		if !strings.Contains(pat, "*") {
			if pat == cpeProduct {
				return true
			}
			continue
		}
		if wildcardMatch(pat, cpeProduct) {
			return true
		}
	}
	return false
}

// wildcardMatch reports whether s matches pattern where "*" matches zero or
// more arbitrary characters.
func wildcardMatch(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		if mid == "" {
			continue
		}
		idx := strings.Index(s, mid)
		if idx < 0 {
			return false
		}
		s = s[idx+len(mid):]
	}
	return strings.HasSuffix(s, last)
}

// ParseCPE23 extracts part, vendor, product, and version from an NVD CPE 2.3
// URI string such as "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", folding any
// non-wildcard update component (parts[6]) into Version (e.g., "8.5:p1" ->
// "8.5p1", "2.0:rc1" -> "2.0-rc1").
func ParseCPE23(criteria string) (CPEMatch, bool) {
	parts := strings.Split(criteria, ":")
	if len(parts) < 6 || parts[0] != "cpe" || parts[1] != "2.3" {
		return CPEMatch{}, false
	}
	vendor := strings.ToLower(strings.TrimSpace(parts[3]))
	product := strings.ToLower(strings.TrimSpace(parts[4]))
	version := strings.ReplaceAll(strings.TrimSpace(parts[5]), `\~`, "~")
	if vendor == "" || vendor == "*" || product == "" || product == "*" {
		return CPEMatch{}, false
	}
	if version == "*" || version == "-" {
		version = ""
	}
	qualifier := 6
	if version != "" && len(parts) > 6 {
		version = joinCPEVersionUpdate(version, parts[6])
		qualifier = 7
	}
	return CPEMatch{
		NeedsContext: slices.ContainsFunc(parts[qualifier:], func(s string) bool { return s != "*" && s != "" }),
		Part:         parts[2],
		Vendor:       vendor,
		Product:      product,
		Version:      version,
	}, true
}

// joinCPEVersionUpdate folds a non-wildcard CPE 2.3 update field (parts[6])
// into a concrete version string (e.g., "8.5"+"p1" -> "8.5p1", "2.0"+"rc1" ->
// "2.0-rc1", "1.1"+"1" -> "1.1-1").
func joinCPEVersionUpdate(version, update string) string {
	version = strings.TrimSpace(version)
	update = strings.TrimSpace(update)
	if version == "" || update == "" || update == "*" || update == "-" {
		return version
	}
	lower := strings.ToLower(update)
	if hasUpdateSuffix(strings.ToLower(version), lower) {
		return version
	}
	if isDirectCPEUpdate(lower) {
		return version + update
	}
	return version + "-" + update
}

// hasUpdateSuffix reports whether lowerVer already terminates with a
// non-numeric update token (such as "p1" in "8.5p1" or "rc1" in "2.0-rc1")
// separated from the preceding version characters by a non-letter boundary.
// Numeric update tokens (such as "1" on "1.1" or "0" on "2.0") are never
// skipped so distinct patch updates are preserved.
func hasUpdateSuffix(lowerVer, lowerUpdate string) bool {
	if len(lowerUpdate) == 0 || !strings.HasSuffix(lowerVer, lowerUpdate) {
		return false
	}
	if lowerUpdate[0] >= '0' && lowerUpdate[0] <= '9' {
		return false
	}
	prefixLen := len(lowerVer) - len(lowerUpdate)
	if prefixLen == 0 {
		return false
	}
	prev := lowerVer[prefixLen-1]
	return !(prev >= 'a' && prev <= 'z')
}

// isDirectCPEUpdate reports whether a CPE update token attaches directly to the
// base version without a hyphen (OpenSSH patch levels like "p1" or single-letter
// releases like "a").
func isDirectCPEUpdate(update string) bool {
	if len(update) == 1 && update[0] >= 'a' && update[0] <= 'z' {
		return true
	}
	if len(update) >= 2 && update[0] == 'p' {
		for i := 1; i < len(update); i++ {
			if update[i] < '0' || update[i] > '9' {
				return false
			}
		}
		return true
	}
	return false
}

// sanitizeVendor converts a CPE vendor token into a safe filename component.
func sanitizeVendor(vendor string) string {
	vendor = strings.ToLower(strings.TrimSpace(vendor))
	var b strings.Builder
	b.Grow(len(vendor))
	for i := 0; i < len(vendor); i++ {
		ch := vendor[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' {
			b.WriteByte(ch)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return ""
	}
	return out
}

// writeBytesAtomic writes raw to a unique temp file in path's directory with
// the given permissions and atomically renames it into place.
func writeBytesAtomic(path string, raw []byte, mode os.FileMode) error {
	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".uniblue-cve-sync-"+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if err := tmpFile.Chmod(mode); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// writeJSONAtomic encodes v as JSON and atomically replaces path using a unique temp file.
func writeJSONAtomic(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeBytesAtomic(path, raw, 0o644)
}

// writeGzipJSONAtomic encodes v as gzipped JSON and atomically replaces path
// using a unique temp file, returning the compressed byte size on disk.
func writeGzipJSONAtomic(path string, v any) (int64, error) {
	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".uniblue-cve-sync-"+filepath.Base(path)+".*.tmp")
	if err != nil {
		return 0, err
	}
	tmp := tmpFile.Name()
	gz := gzip.NewWriter(tmpFile)
	encErr := json.NewEncoder(gz).Encode(v)
	gzErr := gz.Close()
	closeErr := tmpFile.Close()
	if err := errors.Join(encErr, gzErr, closeErr); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	info, err := os.Stat(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return 0, err
	}
	return info.Size(), nil
}

// --- NVD JSON 2.0 wire types (minimal subset needed for fast parsing) ---

type nvdFeedFile struct {
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string         `json:"id"`
	Published    string         `json:"published"`
	VulnStatus   string         `json:"vulnStatus"`
	Descriptions []nvdLangValue `json:"descriptions"`
	Metrics      nvdMetrics     `json:"metrics"`
	// Weaknesses holds the CWE assessments from NVD and assigning authorities.
	Weaknesses []struct {
		// Description contains the identifiers and any placeholders for missing analysis.
		Description []nvdLangValue `json:"description"`
	} `json:"weaknesses"`
	Configurations []nvdConfigNode `json:"configurations"`
}

type nvdLangValue struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	CVSSMetricV40 []nvdCVSSMetric `json:"cvssMetricV40"`
	CVSSMetricV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []nvdCVSSMetric `json:"cvssMetricV30"`
	CVSSMetricV2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

type nvdCVSSMetric struct {
	// Type is "Primary" for the primary source's assessment and "Secondary" for others.
	Type         string `json:"type"`
	BaseSeverity string `json:"baseSeverity"`
	// UserInteractionRequired is optional in CVSS v2 assessments.
	UserInteractionRequired *bool `json:"userInteractionRequired"`
	CVSSData                struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		// Vector is the serialized set of metric values underlying BaseScore.
		Vector string `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdConfigNode struct {
	// Operator determines whether sibling applicability requirements must hold together.
	Operator string `json:"operator"`
	// Nodes contains the alternatives or prerequisites of this configuration.
	Nodes    []nvdConfigNode `json:"nodes"`
	CPEMatch []struct {
		Vulnerable            bool   `json:"vulnerable"`
		Criteria              string `json:"criteria"`
		VersionStartIncluding string `json:"versionStartIncluding"`
		VersionStartExcluding string `json:"versionStartExcluding"`
		VersionEndIncluding   string `json:"versionEndIncluding"`
		VersionEndExcluding   string `json:"versionEndExcluding"`
	} `json:"cpeMatch"`
}

// hasPlatform reports whether this branch contains a non-hardware environmental
// prerequisite (such as a specific OS or companion app). Hardware nodes (part
// "h") pair firmware with its own appliance model and do not require separate OS
// context.
func (n nvdConfigNode) hasPlatform() bool {
	for _, m := range n.CPEMatch {
		if !m.Vulnerable {
			crit := strings.ToLower(strings.TrimSpace(m.Criteria))
			if crit != "" && !strings.HasPrefix(crit, "cpe:2.3:h:") {
				return true
			}
		}
	}
	return slices.ContainsFunc(n.Nodes, nvdConfigNode.hasPlatform)
}

// collectMatches carries AND prerequisites down to the affected ranges, keeping
// independent alternatives in the same advisory eligible for exact matching.
func (n nvdConfigNode) collectMatches(out map[string][]CPEMatch, needsContext bool) {
	needsContext = needsContext || (strings.EqualFold(n.Operator, "AND") && n.hasPlatform())
	for _, cm := range n.CPEMatch {
		if !cm.Vulnerable {
			continue
		}
		m, ok := ParseCPE23(cm.Criteria)
		if !ok {
			continue
		}
		m.StartIncl, m.StartExcl = cm.VersionStartIncluding, cm.VersionStartExcluding
		m.EndIncl, m.EndExcl = cm.VersionEndIncluding, cm.VersionEndExcluding
		m.NeedsContext = m.NeedsContext || needsContext
		out[m.Vendor] = append(out[m.Vendor], m)
	}
	for _, child := range n.Nodes {
		child.collectMatches(out, needsContext)
	}
}

// extractVendorMatches groups vulnerable ranges for indexing and offline lookup.
func extractVendorMatches(configs []nvdConfigNode) map[string][]CPEMatch {
	out := make(map[string][]CPEMatch)
	for _, cfg := range configs {
		cfg.collectMatches(out, false)
	}
	return out
}

// record applies the primary assessment of the newest CVSS version that has one,
// or else the first assessment of the newest version present, and adds CISA KEV metadata.
func (c nvdCVE) record(kev map[string]kevEntry) Record {
	entry, listed := kev[strings.ToUpper(c.ID)]
	rec := Record{ID: c.ID, Published: c.Published[:min(10, len(c.Published))],
		KEV: listed, KEVDateAdded: entry.DateAdded, KEVRansomware: entry.Ransomware == "Known"}
	for _, d := range c.Descriptions {
		if strings.EqualFold(d.Lang, "en") {
			rec.Description = strings.Join(strings.Fields(d.Value), " ")
			break
		}
	}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") && !slices.Contains(rec.CWEs, d.Value) {
				rec.CWEs = append(rec.CWEs, d.Value)
			}
		}
	}
	var fallback *nvdCVSSMetric
	for _, group := range [][]nvdCVSSMetric{c.Metrics.CVSSMetricV40, c.Metrics.CVSSMetricV31, c.Metrics.CVSSMetricV30, c.Metrics.CVSSMetricV2} {
		for i := range group {
			if strings.EqualFold(group[i].Type, "Primary") {
				group[i].apply(&rec)
				return rec
			}
			if fallback == nil {
				fallback = &group[i]
			}
		}
	}
	if fallback != nil {
		fallback.apply(&rec)
	}
	return rec
}

// apply keeps the compact metrics tied to the same vector as the score. CVSS v2
// has no PR metric, but NVD can supply user interaction separately.
func (m nvdCVSSMetric) apply(rec *Record) {
	data := m.CVSSData
	rec.CVSS, rec.CVSSVector = data.BaseScore, data.Vector
	sev, err := checks.ParseSeverity(cmp.Or(data.BaseSeverity, m.BaseSeverity))
	if err != nil {
		sev = severityFromScore(rec.CVSS)
	}
	rec.Severity = sev
	for part := range strings.SplitSeq(strings.Trim(data.Vector, "()"), "/") {
		key, val, _ := strings.Cut(part, ":")
		switch key {
		case "AV":
			rec.AttackVector = val
		case "PR":
			rec.PrivilegesRequired = val
		case "UI":
			rec.UserInteraction = val
		}
	}
	if rec.UserInteraction == "" && m.UserInteractionRequired != nil {
		rec.UserInteraction = "N"
		if *m.UserInteractionRequired {
			rec.UserInteraction = "R"
		}
	}
}

// severityFromScore maps a numeric CVSS score onto UniBlue's Severity scale
// when the upstream metric omits a textual baseSeverity.
func severityFromScore(score float64) checks.Severity {
	switch {
	case score >= 9.0:
		return checks.SeverityCritical
	case score >= 7.0:
		return checks.SeverityHigh
	case score >= 4.0:
		return checks.SeverityMedium
	case score > 0:
		return checks.SeverityLow
	default:
		return checks.SeverityInfo
	}
}
