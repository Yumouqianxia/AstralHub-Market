package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	catalogFormat     = "astralhub.market.signed-catalog"
	catalogSignPrefix = "astralhub-market-catalog-v1\n"
	defaultKeyID      = "market-2026-main"
)

type DepRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type Artifact struct {
	Tag    string `json:"tag,omitempty"`
	File   string `json:"file,omitempty"`
	URL    string `json:"url,omitempty"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type SourceSpec struct {
	Provider       string   `json:"provider,omitempty"`
	GitHubRepo     string   `json:"githubRepo,omitempty"`
	UpstreamURL    string   `json:"upstreamUrl,omitempty"`
	MirrorChyanRID string   `json:"mirrorchyanRid,omitempty"`
	CNBRepo        string   `json:"cnbRepo,omitempty"`
	CNBMirrors     []string `json:"cnbMirrors,omitempty"`
	SHA256         string   `json:"sha256,omitempty"`
	Size           *int64   `json:"size,omitempty"`
	License        string   `json:"license,omitempty"`
	Homepage       string   `json:"homepage,omitempty"`
	Attribution    string   `json:"attribution,omitempty"`
}

type RuntimeSpec struct {
	Engine           string `json:"engine,omitempty"`
	PythonVersion    string `json:"pythonVersion,omitempty"`
	RequirementsPath string `json:"requirementsPath,omitempty"`
	LockfileSHA256   string `json:"lockfileSha256,omitempty"`
	EntryHint        string `json:"entryHint,omitempty"`
}

type ReleaseChannel struct {
	Version     string   `json:"version"`
	Changelog   string   `json:"changelog,omitempty"`
	PublishedAt string   `json:"publishedAt,omitempty"`
	Tag         string   `json:"tag,omitempty"`
	File        string   `json:"file,omitempty"`
	UpstreamURL string   `json:"upstreamUrl,omitempty"`
	CNBMirrors  []string `json:"cnbMirrors,omitempty"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
}

type Entry struct {
	ID                  string          `json:"id"`
	Kind                string          `json:"kind"` // plugin | workflow | bundle | maa-pack | ok-script | native-pack | local-app
	GameKey             string          `json:"gameKey"`
	GameName            string          `json:"gameName"`
	GameIconText        string          `json:"gameIconText,omitempty"`
	Name                string          `json:"name"`
	Summary             string          `json:"summary"`
	Author              string          `json:"author"`
	Version             string          `json:"version"`
	Changelog           string          `json:"changelog,omitempty"`
	SourceURL           string          `json:"sourceUrl,omitempty"`
	Tags                []string        `json:"tags,omitempty"`
	MinAstralHubVersion string          `json:"minAstralHubVersion,omitempty"`
	PackageID           string          `json:"packageId,omitempty"`
	Mode                string          `json:"mode,omitempty"` // queue | daemon
	DefaultEnabled      *bool           `json:"defaultEnabled,omitempty"`
	Requires            []DepRef        `json:"requires,omitempty"`
	Includes            []DepRef        `json:"includes,omitempty"`
	Artifact            *Artifact       `json:"artifact,omitempty"`
	Source              *SourceSpec     `json:"source,omitempty"`
	Runtime             *RuntimeSpec    `json:"runtime,omitempty"`
	PrereleaseOnly      bool            `json:"prereleaseOnly,omitempty"`
	Prerelease          *ReleaseChannel `json:"prerelease,omitempty"`
}

type CatalogPayload struct {
	SchemaVersion int      `json:"schemaVersion"`
	SourceID      string   `json:"sourceId"`
	SourceName    string   `json:"sourceName"`
	Sequence      int64    `json:"sequence"`
	IssuedAt      string   `json:"issuedAt"`
	ExpiresAt     string   `json:"expiresAt"`
	Entries       []Entry  `json:"entries"`
	Revoked       []string `json:"revoked"`
}

type SignedCatalog struct {
	Format        string          `json:"format"`
	SchemaVersion int             `json:"schemaVersion"`
	KeyID         string          `json:"keyId"`
	Signature     string          `json:"signature"`
	Payload       json.RawMessage `json:"payload"`
}

var (
	reEntryID   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	reSHA256Hex = regexp.MustCompile(`^[a-f0-9]{64}$`)
	reASCIIFile = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: market-tool <keygen|validate|build>")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "validate":
		err = cmdValidate(os.Args[2:])
	case "build":
		err = cmdBuild(os.Args[2:])
	case "sync-cnb":
		err = cmdSyncCNB(os.Args[2:])
	case "sync-upstream":
		err = cmdSyncUpstream(os.Args[2:])
	case "discover-ok-script":
		err = cmdDiscoverOkScript(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outPath := fs.String("out", "", "path to write Ed25519 private key (base64)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) == "" {
		return errors.New("-out is required")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Println("PRIVATE_KEY_PATH=" + *outPath)
	fmt.Println("PUBLIC_KEY_B64=" + base64.StdEncoding.EncodeToString(pub))
	return nil
}

func loadEntries(entriesDir string) ([]Entry, error) {
	var paths []string
	err := filepath.WalkDir(entriesDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var entries []Entry
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		var e Entry
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("decode %s: %w", p, err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

func validateEntries(entries []Entry) error {
	if len(entries) == 0 {
		return errors.New("no entries found")
	}
	byKey := map[string]Entry{}
	seenID := map[string]bool{}
	for _, e := range entries {
		if !reEntryID.MatchString(e.ID) {
			return fmt.Errorf("invalid entry id %q", e.ID)
		}
		if seenID[e.ID] {
			return fmt.Errorf("duplicate entry id %q", e.ID)
		}
		seenID[e.ID] = true
		if strings.TrimSpace(e.Name) == "" || strings.TrimSpace(e.Version) == "" || strings.TrimSpace(e.Author) == "" {
			return fmt.Errorf("entry %q missing name/version/author", e.ID)
		}
		if strings.TrimSpace(e.GameKey) == "" || strings.TrimSpace(e.GameName) == "" {
			return fmt.Errorf("entry %q missing gameKey/gameName", e.ID)
		}
		switch e.Kind {
		case "plugin":
			if strings.TrimSpace(e.PackageID) == "" {
				return fmt.Errorf("plugin %q missing packageId", e.ID)
			}
			if e.Artifact == nil {
				return fmt.Errorf("plugin %q missing artifact", e.ID)
			}
		case "workflow":
			if e.Artifact == nil {
				return fmt.Errorf("workflow %q missing artifact", e.ID)
			}
		case "bundle":
			if len(e.Includes) == 0 {
				return fmt.Errorf("bundle %q must declare non-empty includes", e.ID)
			}
		case "maa-pack":
			if e.Source == nil && e.Artifact == nil && e.Prerelease == nil {
				return fmt.Errorf("maa-pack %q must declare source, artifact, or prerelease", e.ID)
			}
			if e.Source != nil && (e.Source.CNBRepo != "" || len(e.Source.CNBMirrors) > 0) {
				return fmt.Errorf("maa-pack %q must not use CNB mirrors (use mirrorchyanRid or GitHub Release)", e.ID)
			}
			if e.Prerelease != nil && len(e.Prerelease.CNBMirrors) > 0 {
				return fmt.Errorf("maa-pack %q prerelease must not use CNB mirrors", e.ID)
			}
		case "ok-script", "native-pack", "local-app":
			if e.Source == nil && e.Artifact == nil && e.Prerelease == nil {
				return fmt.Errorf("%s %q must declare source, artifact, or prerelease", e.Kind, e.ID)
			}
		default:
			return fmt.Errorf("entry %q has unsupported kind %q", e.ID, e.Kind)
		}
		isMaa := e.Kind == "maa-pack" || (e.Runtime != nil && strings.EqualFold(e.Runtime.Engine, "maa"))
		if isMaa {
			if e.Source != nil && (e.Source.CNBRepo != "" || len(e.Source.CNBMirrors) > 0 || isCNBHost(e.Source.UpstreamURL)) {
				return fmt.Errorf("maa entry %q must not use CNB mirrors or cnb.cool URLs", e.ID)
			}
			if e.Artifact != nil && isCNBHost(e.Artifact.URL) {
				return fmt.Errorf("maa entry %q artifact.url must not use cnb.cool", e.ID)
			}
			if e.Prerelease != nil && (len(e.Prerelease.CNBMirrors) > 0 || isCNBHost(e.Prerelease.UpstreamURL)) {
				return fmt.Errorf("maa entry %q prerelease must not use CNB mirrors or cnb.cool URLs", e.ID)
			}
		}

		// Reject mutable branch archives across ALL URL fields and enforce consistent 64-hex SHA-256 pins.
		if e.Source != nil {
			if e.Source.UpstreamURL != "" {
				if !strings.HasPrefix(e.Source.UpstreamURL, "https://") {
					return fmt.Errorf("entry %q source.upstreamUrl must use https://", e.ID)
				}
				if isMutableBranchArchiveURL(e.Source.UpstreamURL) {
					return fmt.Errorf("entry %q source.upstreamUrl must not point to mutable branch archive %q", e.ID, e.Source.UpstreamURL)
				}
				if !reSHA256Hex.MatchString(strings.ToLower(e.Source.SHA256)) {
					return fmt.Errorf("entry %q source with upstreamUrl must provide valid 64-hex sha256", e.ID)
				}
				if e.Source.Size == nil || *e.Source.Size <= 0 {
					return fmt.Errorf("entry %q source with upstreamUrl must provide positive size", e.ID)
				}
			}
			for _, m := range e.Source.CNBMirrors {
				if !strings.HasPrefix(m, "https://") || isMutableBranchArchiveURL(m) {
					return fmt.Errorf("entry %q source.cnbMirrors contains invalid or mutable URL %q", e.ID, m)
				}
			}
		}
		if e.Source != nil && e.Artifact != nil && e.Source.SHA256 != "" && e.Artifact.SHA256 != "" {
			if !strings.EqualFold(e.Source.SHA256, e.Artifact.SHA256) {
				return fmt.Errorf("entry %q has conflicting source.sha256 and artifact.sha256", e.ID)
			}
		}
		if e.PrereleaseOnly {
			if e.Prerelease == nil {
				return fmt.Errorf("entry %q sets prereleaseOnly=true but has no prerelease object", e.ID)
			}
			if e.Artifact != nil || (e.Source != nil && (e.Source.UpstreamURL != "" || e.Source.SHA256 != "" || e.Source.Size != nil || e.Source.CNBRepo != "" || len(e.Source.CNBMirrors) > 0)) {
				return fmt.Errorf("entry %q sets prereleaseOnly=true and must not carry any top-level stable URLs, CNB mirrors, or stable SHA/size", e.ID)
			}
		}
		if e.Prerelease != nil {
			if strings.TrimSpace(e.Prerelease.Version) == "" {
				return fmt.Errorf("entry %q prerelease missing version", e.ID)
			}
			if !reSHA256Hex.MatchString(strings.ToLower(e.Prerelease.SHA256)) {
				return fmt.Errorf("entry %q prerelease has invalid sha256 %q", e.ID, e.Prerelease.SHA256)
			}
			if e.Prerelease.Size <= 0 {
				return fmt.Errorf("entry %q prerelease has invalid size %d", e.ID, e.Prerelease.Size)
			}
			if !strings.HasPrefix(e.Prerelease.UpstreamURL, "https://") {
				return fmt.Errorf("entry %q prerelease.upstreamUrl must use https://", e.ID)
			}
			if isMutableBranchArchiveURL(e.Prerelease.UpstreamURL) {
				return fmt.Errorf("entry %q prerelease.upstreamUrl must not point to mutable branch archive", e.ID)
			}
			for _, m := range e.Prerelease.CNBMirrors {
				if !strings.HasPrefix(m, "https://") || isMutableBranchArchiveURL(m) {
					return fmt.Errorf("entry %q prerelease.cnbMirrors contains invalid or mutable URL %q", e.ID, m)
				}
			}
		}
		if e.Artifact != nil {
			if !reSHA256Hex.MatchString(strings.ToLower(e.Artifact.SHA256)) {
				return fmt.Errorf("entry %q has invalid sha256 %q", e.ID, e.Artifact.SHA256)
			}
			if e.Artifact.Size <= 0 {
				return fmt.Errorf("entry %q has invalid size %d", e.ID, e.Artifact.Size)
			}
			if e.Artifact.URL != "" {
				if !strings.HasPrefix(e.Artifact.URL, "https://") || isMutableBranchArchiveURL(e.Artifact.URL) {
					return fmt.Errorf("entry %q artifact.url is invalid or mutable branch archive %q", e.ID, e.Artifact.URL)
				}
			}
			if e.Artifact.Tag != "" || e.Artifact.File != "" {
				if e.Artifact.Tag == "" || e.Artifact.File == "" {
					return fmt.Errorf("entry %q artifact must specify both tag and file", e.ID)
				}
				if !reASCIIFile.MatchString(e.Artifact.File) {
					return fmt.Errorf("entry %q artifact file %q must be ASCII-only", e.ID, e.Artifact.File)
				}
			} else if !strings.HasPrefix(e.Artifact.URL, "https://") {
				return fmt.Errorf("entry %q artifact must provide tag+file or https url", e.ID)
			}
		}
		byKey[e.ID+"@"+e.Version] = e
	}
	for _, e := range entries {
		for _, dep := range e.Requires {
			if _, ok := byKey[dep.ID+"@"+dep.Version]; !ok {
				return fmt.Errorf("entry %q requires missing %s@%s", e.ID, dep.ID, dep.Version)
			}
		}
		for _, inc := range e.Includes {
			if _, ok := byKey[inc.ID+"@"+inc.Version]; !ok {
				return fmt.Errorf("bundle %q includes missing %s@%s", e.ID, inc.ID, inc.Version)
			}
		}
	}
	// Cycle detection across requires + includes
	state := map[string]int{} // 0=unvisited, 1=visiting, 2=done
	byID := map[string]Entry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	var dfs func(id string) error
	dfs = func(id string) error {
		if state[id] == 1 {
			return fmt.Errorf("dependency cycle involving %q", id)
		}
		if state[id] == 2 {
			return nil
		}
		state[id] = 1
		e := byID[id]
		for _, d := range e.Requires {
			if err := dfs(d.ID); err != nil {
				return err
			}
		}
		for _, d := range e.Includes {
			if err := dfs(d.ID); err != nil {
				return err
			}
		}
		state[id] = 2
		return nil
	}
	for _, e := range entries {
		if err := dfs(e.ID); err != nil {
			return err
		}
	}
	return nil
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	entriesDir := fs.String("entries", "entries", "entries directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	entries, err := loadEntries(*entriesDir)
	if err != nil {
		return err
	}
	if err := validateEntries(entries); err != nil {
		return err
	}
	fmt.Printf("OK: validated %d entries\n", len(entries))
	return nil
}

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	entriesDir := fs.String("entries", "entries", "entries directory")
	keyPath := fs.String("key", "", "Ed25519 private key file (base64)")
	keyID := fs.String("key-id", defaultKeyID, "signing key identifier")
	sourceID := fs.String("source-id", "astralhub-official", "catalog source ID")
	sourceName := fs.String("source-name", "星枢官方精选市场", "catalog display name")
	seq := fs.Int64("sequence", 1, "monotonically increasing sequence number")
	ttlDays := fs.Int("ttl-days", 180, "catalog validity period in days")
	outPath := fs.String("out", "dist/catalog.signed.json", "output signed catalog path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*keyPath) == "" {
		return errors.New("-key is required")
	}
	rawKey, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(rawKey)))
	if err != nil {
		return fmt.Errorf("decode private key: %w", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid Ed25519 private key length %d", len(privBytes))
	}
	priv := ed25519.PrivateKey(privBytes)
	pub := priv.Public().(ed25519.PublicKey)

	entries, err := loadEntries(*entriesDir)
	if err != nil {
		return err
	}
	if err := validateEntries(entries); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	payload := CatalogPayload{
		SchemaVersion: 1,
		SourceID:      *sourceID,
		SourceName:    *sourceName,
		Sequence:      *seq,
		IssuedAt:      now.Format(time.RFC3339),
		ExpiresAt:     now.Add(time.Duration(*ttlDays) * 24 * time.Hour).Format(time.RFC3339),
		Entries:       entries,
		Revoked:       []string{},
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	msg := append([]byte(catalogSignPrefix), payloadBytes...)
	sig := ed25519.Sign(priv, msg)
	signed := SignedCatalog{
		Format:        catalogFormat,
		SchemaVersion: 1,
		KeyID:         *keyID,
		Signature:     base64.StdEncoding.EncodeToString(sig),
		Payload:       json.RawMessage(payloadBytes),
	}
	outBytes, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return err
	}
	outBytes = append(outBytes, '\n')
	// Self-verify the emitted file using the exact canonical compact-payload verification rule.
	var check SignedCatalog
	if err := json.Unmarshal(outBytes, &check); err != nil {
		return fmt.Errorf("self-verify unmarshal failed: %w", err)
	}
	var compactCheck bytes.Buffer
	if err := json.Compact(&compactCheck, check.Payload); err != nil {
		return fmt.Errorf("self-verify compact failed: %w", err)
	}
	if !ed25519.Verify(pub, append([]byte(catalogSignPrefix), compactCheck.Bytes()...), sig) {
		return errors.New("self-verify Ed25519 signature check failed")
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, outBytes, 0o644); err != nil {
		return err
	}
	sum := sha256.Sum256(outBytes)
	fmt.Printf("BUILT=%s\nENTRIES=%d\nSEQUENCE=%d\nSHA256=%s\nPUBLIC_KEY_B64=%s\n",
		*outPath, len(entries), *seq, hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(pub))
	return nil
}
