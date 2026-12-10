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
	"os"
	"regexp"
	"strings"
	"time"
)

type UpstreamTarget struct {
	EntryFile   string `json:"entryFile"`
	GitHubRepo  string `json:"githubRepo"`
	AssetRegex  string `json:"assetRegex"`
	MaxPages    int    `json:"maxPages,omitempty"`
	AllowPre    bool   `json:"allowPrerelease"`
	CNBSync     bool   `json:"cnbSync,omitempty"`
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

func cmdSyncUpstream(args []string) error {
	fs := flag.NewFlagSet("sync-upstream", flag.ContinueOnError)
	cfgPath := fs.String("config", "upstream.json", "path to upstream sync config")
	allowRetag := fs.Bool("allow-retag", false, "allow different sha256 for an already-published tag+file")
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

	client := &http.Client{Timeout: 5 * time.Minute}
	ghToken := strings.TrimSpace(os.Getenv("GH_TOKEN"))
	if ghToken == "" {
		ghToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}

	updatedCount := 0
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

		stableRel, stableAsset, preRel, preAsset, err := fetchDualChannelReleases(
			client, ghToken, t.GitHubRepo, reAsset, maxPages, t.AllowPre,
		)
		if err != nil {
			fmt.Printf("  WARN: preserving last-known-good for %s (%v)\n", t.EntryFile, err)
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

		if stableRel != nil && stableAsset != nil {
			sha, size, err := resolveAssetSHA256(client, ghToken, stableAsset)
			if err != nil {
				fmt.Printf("  WARN: hash stable %s failed (%v); preserving\n", stableAsset.Name, err)
				continue
			}
			if !*allowRetag && entry.Source != nil && entry.Source.UpstreamURL == stableAsset.BrowserDownloadURL &&
				entry.Source.SHA256 != "" && !strings.EqualFold(entry.Source.SHA256, sha) {
				return fmt.Errorf("refusing silent retag mutation for %s (%s): old=%s new=%s",
					entry.ID, stableRel.TagName, entry.Source.SHA256, sha)
			}
			ver := strings.TrimPrefix(stableRel.TagName, "v")
			entry.Version = ver
			entry.PrereleaseOnly = false
			if entry.Source == nil {
				entry.Source = &SourceSpec{}
			}
			entry.Source.GitHubRepo = t.GitHubRepo
			entry.Source.UpstreamURL = stableAsset.BrowserDownloadURL
			entry.Source.SHA256 = sha
			entry.Source.Size = size
			if cl := firstSummaryLine(stableRel.Body); cl != "" {
				entry.Changelog = cl
			}
			fmt.Printf("  STABLE: %s (%s, %d bytes, sha256=%s...)\n", ver, stableAsset.Name, size, sha[:12])
		}

		if preRel != nil && preAsset != nil {
			sha, size, err := resolveAssetSHA256(client, ghToken, preAsset)
			if err != nil {
				fmt.Printf("  WARN: hash prerelease %s failed (%v); skipping prerelease\n", preAsset.Name, err)
			} else {
				if !*allowRetag && entry.Prerelease != nil && entry.Prerelease.UpstreamURL == preAsset.BrowserDownloadURL &&
					entry.Prerelease.SHA256 != "" && !strings.EqualFold(entry.Prerelease.SHA256, sha) {
					return fmt.Errorf("refusing silent retag mutation for %s prerelease (%s)", entry.ID, preRel.TagName)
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
					// Beta-only project: keep top-level stable URL empty so legacy clients cannot bypass opt-in.
					entry.PrereleaseOnly = true
					entry.Version = ver
					if entry.Source != nil {
						entry.Source.UpstreamURL = ""
						entry.Source.SHA256 = ""
						entry.Source.Size = 0
					}
					entry.Artifact = nil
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

	fmt.Printf("SYNC_DONE updated=%d\n", updatedCount)
	return nil
}

func fetchDualChannelReleases(
	client *http.Client,
	token string,
	repo string,
	reAsset *regexp.Regexp,
	maxPages int,
	allowPre bool,
) (*ghRelease, *ghAsset, *ghRelease, *ghAsset, error) {
	var stableRel *ghRelease
	var stableAsset *ghAsset
	var preRel *ghRelease
	var preAsset *ghAsset

	for page := 1; page <= maxPages; page++ {
		url := fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=30&page=%d", repo, page)
		var body []byte
		var statusCode int
		var lastErr error
		for attempt := 0; attempt < 3; attempt++ {
			req, err := http.NewRequest("GET", url, nil)
			if err != nil {
				return nil, nil, nil, nil, err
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
			return nil, nil, nil, nil, lastErr
		}
		if statusCode != 200 {
			return nil, nil, nil, nil, fmt.Errorf("GitHub API HTTP %d for %s", statusCode, repo)
		}
		var rels []ghRelease
		if err := json.Unmarshal(body, &rels); err != nil {
			return nil, nil, nil, nil, err
		}
		if len(rels) == 0 {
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

		// Once we have found stable (and either already saw a newer prerelease or confirmed none is newer), stop paginating.
		if stableRel != nil {
			break
		}
	}

	if stableRel == nil && preRel == nil {
		return nil, nil, nil, nil, fmt.Errorf("no matching release asset found for %s", repo)
	}
	return stableRel, stableAsset, preRel, preAsset, nil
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
	// Fallback: stream download and compute SHA-256 directly.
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
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", 0, fmt.Errorf("download HTTP %d", resp.StatusCode)
	}
	hasher := sha256.New()
	n, err := io.Copy(hasher, resp.Body)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), n, nil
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
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	reLink := regexp.MustCompile(`-\s+\[([^\]]+)\]\(https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)\)`)
	matches := reLink.FindAllStringSubmatch(string(raw), -1)
	for _, m := range matches {
		fmt.Printf("%s => https://github.com/%s\n", m[1], m[2])
	}
	return nil
}
