package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type UpstreamTarget struct {
	EntryFile  string `json:"entryFile"`
	GitHubRepo string `json:"githubRepo"`
	AssetRegex string `json:"assetRegex"`
	MaxPages   int    `json:"maxPages,omitempty"`
	AllowPre   bool   `json:"allowPrerelease"`
}

type UpstreamConfig struct {
	Targets []UpstreamTarget `json:"targets"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt string    `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"` // GitHub API "sha256:<64hex>" when available
}

func isCNBHost(rawURL string) bool {
	if strings.TrimSpace(rawURL) == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return host == "cnb.cool" || strings.HasSuffix(host, ".cnb.cool")
}

func isMutableBranchArchiveURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	rawPath := strings.ToLower(u.Path)
	// Reject any path traversal or backslash tricks before normalization.
	if strings.Contains(rawPath, "\\") || strings.Contains(rawPath, "..") {
		return true
	}
	p := path.Clean(rawPath)
	if strings.Contains(p, "/archive/refs/heads/") ||
		strings.Contains(p, "/-/archive/") ||
		strings.Contains(p, "/tarball/") ||
		strings.Contains(p, "/zipball/") {
		return true
	}
	// Reject GitHub shorthand branch archives like /archive/main.zip, /archive/master.tar.gz, /archive/HEAD.zip.
	if idx := strings.Index(p, "/archive/"); idx >= 0 {
		rest := p[idx+len("/archive/"):]
		if !strings.HasPrefix(rest, "refs/tags/") {
			return true
		}
	}
	return false
}

func loadDigestLedger(ledgerPath string) (map[string]string, error) {
	ledger := make(map[string]string)
	raw, err := os.ReadFile(ledgerPath)
	if errors.Is(err, os.ErrNotExist) {
		return ledger, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil, fmt.Errorf("parse digest ledger %s: %w", ledgerPath, err)
	}
	return ledger, nil
}

func saveDigestLedger(ledgerPath string, ledger map[string]string) error {
	out, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')
	return os.WriteFile(ledgerPath, out, 0o644)
}

func checkAndRecordRetag(
	ledger map[string]string,
	entry *Entry,
	repo, tag, assetName, assetURL, newSHA string,
	allowRetag bool,
) error {
	keyTagFile := fmt.Sprintf("%s|%s|%s", strings.ToLower(repo), tag, assetName)
	checkPrev := func(label, prevSHA string) error {
		if prevSHA != "" && !strings.EqualFold(prevSHA, newSHA) && !allowRetag {
			return fmt.Errorf("refusing silent retag mutation for %s (%s): old=%s new=%s",
				entry.ID, label, prevSHA, newSHA)
		}
		return nil
	}
	// Check cross-channel in current entry (catches prerelease->stable promotion mutation).
	if entry.Source != nil && entry.Source.UpstreamURL == assetURL {
		if err := checkPrev("entry.source", entry.Source.SHA256); err != nil {
			return err
		}
	}
	if entry.Prerelease != nil &&
		(entry.Prerelease.UpstreamURL == assetURL || (entry.Prerelease.Tag == tag && entry.Prerelease.File == assetName)) {
		if err := checkPrev("entry.prerelease", entry.Prerelease.SHA256); err != nil {
			return err
		}
	}
	// Check historical ledger across all prior syncs (catches rollback/re-appearance mutation).
	if prev, ok := ledger[keyTagFile]; ok {
		if err := checkPrev(keyTagFile, prev); err != nil {
			return err
		}
	}
	if prev, ok := ledger[assetURL]; ok {
		if err := checkPrev(assetURL, prev); err != nil {
			return err
		}
	}
	ledger[keyTagFile] = strings.ToLower(newSHA)
	ledger[assetURL] = strings.ToLower(newSHA)
	return nil
}

func cmdSyncUpstream(args []string) error {
	fs := flag.NewFlagSet("sync-upstream", flag.ContinueOnError)
	cfgPath := fs.String("config", "upstream.json", "path to upstream sync config")
	ledgerFlag := fs.String("ledger", "", "path to historical sha256 retag ledger (default: <config_dir>/upstream-digests.json)")
	allowRetag := fs.Bool("allow-retag", false, "allow different sha256 for an already-published tag+file")
	strict := fs.Bool("strict", false, "exit non-zero if any target fails upstream fetch or hashing")
	dryRun := fs.Bool("dry-run", false, "print updates without modifying entry files")
	if err := fs.Parse(args); err != nil {
		return err
	}

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", *cfgPath, err)
	}
	var cfg UpstreamConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse %s: %w", *cfgPath, err)
	}
	if len(cfg.Targets) == 0 {
		return errors.New("upstream config has no targets")
	}

	ledgerPath := *ledgerFlag
	if ledgerPath == "" {
		ledgerPath = filepath.Join(filepath.Dir(*cfgPath), "upstream-digests.json")
	}
	ledger, err := loadDigestLedger(ledgerPath)
	if err != nil {
		return err
	}

	client := &http.Client{Timeout: 5 * time.Minute}
	ghToken := strings.TrimSpace(os.Getenv("GH_TOKEN"))
	if ghToken == "" {
		ghToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}

	updatedCount := 0
	failedCount := 0
	for _, t := range cfg.Targets {
		fmt.Printf("[sync] %s (%s)...\n", t.EntryFile, t.GitHubRepo)
		reAsset, err := regexp.Compile(t.AssetRegex)
		if err != nil {
			return fmt.Errorf("invalid assetRegex for %s: %w", t.EntryFile, err)
		}
		maxPages := t.MaxPages
		if maxPages <= 0 {
			maxPages = 5
		}

		stableRel, stableAsset, preRel, preAsset, exhaustedAllPages, err := fetchDualChannelReleases(
			client, ghToken, t.GitHubRepo, reAsset, maxPages, t.AllowPre,
		)
		if err != nil {
			fmt.Printf("  WARN: preserving last-known-good for %s (%v)\n", t.EntryFile, err)
			failedCount++
			continue
		}

		entryRaw, err := os.ReadFile(t.EntryFile)
		if err != nil {
			return fmt.Errorf("read entry %s: %w", t.EntryFile, err)
		}
		var entry Entry
		if err := json.Unmarshal(entryRaw, &entry); err != nil {
			return fmt.Errorf("parse entry %s: %w", t.EntryFile, err)
		}

		// Seed any pre-existing entry pins (source, artifact, prerelease) into the ledger before
		// updating or clearing so replaced releases remain protected if they ever reappear.
		if entry.Source != nil && entry.Source.UpstreamURL != "" && reSHA256Hex.MatchString(strings.ToLower(entry.Source.SHA256)) {
			if _, ok := ledger[entry.Source.UpstreamURL]; !ok {
				ledger[entry.Source.UpstreamURL] = strings.ToLower(entry.Source.SHA256)
			}
		}
		if entry.Artifact != nil && reSHA256Hex.MatchString(strings.ToLower(entry.Artifact.SHA256)) {
			if entry.Artifact.URL != "" {
				if _, ok := ledger[entry.Artifact.URL]; !ok {
					ledger[entry.Artifact.URL] = strings.ToLower(entry.Artifact.SHA256)
				}
			}
			if entry.Artifact.Tag != "" && entry.Artifact.File != "" {
				k := fmt.Sprintf("%s|%s|%s", strings.ToLower(t.GitHubRepo), entry.Artifact.Tag, entry.Artifact.File)
				if _, ok := ledger[k]; !ok {
					ledger[k] = strings.ToLower(entry.Artifact.SHA256)
				}
			}
		}
		if entry.Prerelease != nil && entry.Prerelease.UpstreamURL != "" && reSHA256Hex.MatchString(strings.ToLower(entry.Prerelease.SHA256)) {
			if _, ok := ledger[entry.Prerelease.UpstreamURL]; !ok {
				ledger[entry.Prerelease.UpstreamURL] = strings.ToLower(entry.Prerelease.SHA256)
			}
			if entry.Prerelease.Tag != "" && entry.Prerelease.File != "" {
				k := fmt.Sprintf("%s|%s|%s", strings.ToLower(t.GitHubRepo), entry.Prerelease.Tag, entry.Prerelease.File)
				if _, ok := ledger[k]; !ok {
					ledger[k] = strings.ToLower(entry.Prerelease.SHA256)
				}
			}
		}

		if stableRel != nil && stableAsset != nil {
			sha, size, err := resolveAssetSHA256(client, ghToken, stableAsset)
			if err != nil {
				fmt.Printf("  WARN: hash stable %s failed (%v); preserving\n", stableAsset.Name, err)
				failedCount++
				continue
			}
			if err := checkAndRecordRetag(ledger, &entry, t.GitHubRepo, stableRel.TagName, stableAsset.Name, stableAsset.BrowserDownloadURL, sha, *allowRetag); err != nil {
				return err
			}
			ver := strings.TrimPrefix(stableRel.TagName, "v")
			entry.Version = ver
			entry.PrereleaseOnly = false
			// Clear any superseded top-level artifact so its old SHA cannot conflict with the new source.sha256.
			entry.Artifact = nil
			if entry.Source == nil {
				entry.Source = &SourceSpec{}
			}
			entry.Source.GitHubRepo = t.GitHubRepo
			entry.Source.UpstreamURL = stableAsset.BrowserDownloadURL
			entry.Source.SHA256 = sha
			sz := size
			entry.Source.Size = &sz
			if cl := firstSummaryLine(stableRel.Body); cl != "" {
				entry.Changelog = cl
			}
			fmt.Printf("  STABLE: %s (%s, %d bytes, sha256=%s...)\n", ver, stableAsset.Name, size, sha[:12])
		}

		if preRel != nil && preAsset != nil {
			sha, size, err := resolveAssetSHA256(client, ghToken, preAsset)
			if err != nil {
				fmt.Printf("  WARN: hash prerelease %s failed (%v); skipping prerelease\n", preAsset.Name, err)
				failedCount++
			} else {
				if err := checkAndRecordRetag(ledger, &entry, t.GitHubRepo, preRel.TagName, preAsset.Name, preAsset.BrowserDownloadURL, sha, *allowRetag); err != nil {
					return err
				}
				ver := strings.TrimPrefix(preRel.TagName, "v")
				entry.Prerelease = &ReleaseChannel{
					Version:     ver,
					Changelog:   firstSummaryLine(preRel.Body),
					PublishedAt: preRel.PublishedAt,
					Tag:         preRel.TagName,
					File:        preAsset.Name,
					UpstreamURL: preAsset.BrowserDownloadURL,
					SHA256:      sha,
					Size:        size,
				}
				if stableRel == nil {
					hasSourceStable := entry.Source != nil &&
						entry.Source.UpstreamURL != "" && reSHA256Hex.MatchString(strings.ToLower(entry.Source.SHA256))
					hasArtifactStable := entry.Artifact != nil &&
						reSHA256Hex.MatchString(strings.ToLower(entry.Artifact.SHA256))
					hasExistingStable := !entry.PrereleaseOnly && (hasSourceStable || hasArtifactStable)
					if hasExistingStable && !exhaustedAllPages {
						// Bounded search hit maxPages before seeing a stable release: preserve known-good stable!
						fmt.Printf("  WARN: hit maxPages=%d without seeing stable for %s; preserving existing stable v%s\n", maxPages, entry.ID, entry.Version)
					} else {
						// Confirmed beta-only project: clear all top-level stable URLs/mirrors/SHAs.
						entry.PrereleaseOnly = true
						entry.Version = ver
						if entry.Source != nil {
							entry.Source.UpstreamURL = ""
							entry.Source.SHA256 = ""
							entry.Source.Size = nil
							entry.Source.CNBRepo = ""
							entry.Source.CNBMirrors = nil
						}
						entry.Artifact = nil
					}
				}
				fmt.Printf("  PRERELEASE: %s (%s, %d bytes, sha256=%s...)\n", ver, preAsset.Name, size, sha[:12])
			}
		} else if stableRel != nil {
			// Clear stale prerelease when stable has caught up.
			entry.Prerelease = nil
		}

		if !*dryRun {
			out, err := json.MarshalIndent(entry, "", "  ")
			if err != nil {
				return err
			}
			out = append(out, '\n')
			if err := os.WriteFile(t.EntryFile, out, 0o644); err != nil {
				return err
			}
			updatedCount++
		}
	}

	if !*dryRun {
		if err := saveDigestLedger(ledgerPath, ledger); err != nil {
			return fmt.Errorf("write digest ledger %s: %w", ledgerPath, err)
		}
	}

	fmt.Printf("SYNC_DONE updated=%d failed=%d\n", updatedCount, failedCount)
	if *strict && failedCount > 0 {
		return fmt.Errorf("sync-upstream failed on %d target(s) under -strict mode", failedCount)
	}
	return nil
}

func fetchDualChannelReleases(
	client *http.Client,
	token string,
	repo string,
	reAsset *regexp.Regexp,
	maxPages int,
	allowPre bool,
) (*ghRelease, *ghAsset, *ghRelease, *ghAsset, bool, error) {
	const perPage = 30
	var stableRel *ghRelease
	var stableAsset *ghAsset
	var preRel *ghRelease
	var preAsset *ghAsset
	exhaustedAllPages := false

	for page := 1; page <= maxPages; page++ {
		reqURL := fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=%d&page=%d", repo, perPage, page)
		var body []byte
		var statusCode int
		var lastErr error
		for attempt := 0; attempt < 3; attempt++ {
			req, err := http.NewRequest("GET", reqURL, nil)
			if err != nil {
				return nil, nil, nil, nil, false, err
			}
			req.Header.Set("User-Agent", "AstralHub-Market-Sync/2.0")
			req.Header.Set("Accept", "application/vnd.github+json")
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := client.Do(req)
			if err != nil {
				lastErr = err
				time.Sleep(time.Duration(attempt+1) * time.Second)
				continue
			}
			statusCode = resp.StatusCode
			body, lastErr = io.ReadAll(resp.Body)
			resp.Body.Close()
			if lastErr == nil && statusCode == 200 {
				break
			}
			if statusCode == 502 || statusCode == 503 || statusCode == 504 {
				time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
				continue
			}
			break
		}
		if lastErr != nil {
			return nil, nil, nil, nil, false, lastErr
		}
		if statusCode != 200 {
			return nil, nil, nil, nil, false, fmt.Errorf("GitHub API HTTP %d for %s", statusCode, repo)
		}
		var rels []ghRelease
		if err := json.Unmarshal(body, &rels); err != nil {
			return nil, nil, nil, nil, false, err
		}
		if len(rels) == 0 {
			exhaustedAllPages = true
			break
		}

		for i := range rels {
			r := rels[i]
			if r.Draft {
				continue
			}
			matched := matchSingleAsset(r.Assets, reAsset)
			if matched == nil {
				continue
			}
			if !r.Prerelease {
				if stableRel == nil {
					rc := r
					ac := *matched
					stableRel = &rc
					stableAsset = &ac
				}
			} else if allowPre && preRel == nil && stableRel == nil {
				// GitHub returns releases newest-first: only capture a prerelease if it is newer than stable.
				rc := r
				ac := *matched
				preRel = &rc
				preAsset = &ac
			}
		}

		if len(rels) < perPage {
			exhaustedAllPages = true
			break
		}
		// Once we have found stable (and either already saw a newer prerelease or confirmed none is newer), stop paginating.
		if stableRel != nil {
			break
		}
	}

	if stableRel == nil && preRel == nil {
		return nil, nil, nil, nil, exhaustedAllPages, fmt.Errorf("no matching release asset found for %s", repo)
	}
	return stableRel, stableAsset, preRel, preAsset, exhaustedAllPages, nil
}

func matchSingleAsset(assets []ghAsset, re *regexp.Regexp) *ghAsset {
	var found *ghAsset
	for i := range assets {
		if re.MatchString(assets[i].Name) {
			if found != nil {
				// Ambiguous match: require deterministic single-asset match.
				return nil
			}
			a := assets[i]
			found = &a
		}
	}
	return found
}

func resolveAssetSHA256(client *http.Client, token string, a *ghAsset) (string, int64, error) {
	// Fast path: GitHub API now exposes immutable `digest: "sha256:<64hex>"` on release assets.
	if strings.HasPrefix(strings.ToLower(a.Digest), "sha256:") {
		h := strings.ToLower(strings.TrimPrefix(a.Digest, "sha256:"))
		if reSHA256Hex.MatchString(h) && a.Size > 0 {
			return h, a.Size, nil
		}
	}
	// Fallback: stream download with 3-attempt retry on transient transport/gateway errors.
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequest("GET", a.BrowserDownloadURL, nil)
		if err != nil {
			return "", 0, err
		}
		req.Header.Set("User-Agent", "AstralHub-Market-Sync/2.0")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * time.Second)
			continue
		}
		if resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504 {
			resp.Body.Close()
			lastErr = fmt.Errorf("download HTTP %d", resp.StatusCode)
			time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return "", 0, fmt.Errorf("download HTTP %d", resp.StatusCode)
		}
		hasher := sha256.New()
		n, copyErr := io.Copy(hasher, resp.Body)
		resp.Body.Close()
		if copyErr != nil {
			lastErr = copyErr
			time.Sleep(time.Duration(attempt+1) * time.Second)
			continue
		}
		return hex.EncodeToString(hasher.Sum(nil)), n, nil
	}
	return "", 0, lastErr
}

func firstSummaryLine(body string) string {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
		if len(t) >= 4 {
			if len(t) > 160 {
				return t[:160]
			}
			return t
		}
	}
	return ""
}

func cmdDiscoverOkScript(args []string) error {
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get("https://raw.githubusercontent.com/ok-oldking/ok-script/main/README.md")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("discover-ok-script: GitHub returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	reLink := regexp.MustCompile(`-\s+\[([^\]]+)\]\(https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\)`)
	matches := reLink.FindAllStringSubmatch(string(raw), -1)
	if len(matches) == 0 {
		return errors.New("discover-ok-script: no ok-script repositories matched in upstream README")
	}
	for _, m := range matches {
		fmt.Printf("%s => https://github.com/%s\n", m[1], m[2])
	}
	return nil
}
