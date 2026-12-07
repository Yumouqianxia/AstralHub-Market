package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultCNBAPIBase = "https://api.cnb.cool"

type cnbSyncClient struct {
	apiBase    string
	token      string
	httpClient *http.Client
}

type cnbRel struct {
	ID      string `json:"id"`
	TagName string `json:"tag_name"`
}

func (c *cnbSyncClient) doAPI(ctx context.Context, method, endpoint string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.cnb.api+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, out, nil
}

func (c *cnbSyncClient) ensureRelease(ctx context.Context, repo, tag, name, body string) (string, error) {
	getURL := fmt.Sprintf("%s/%s/-/releases/tags/%s", c.apiBase, repo, url.PathEscape(tag))
	code, raw, err := c.doAPI(ctx, http.MethodGet, getURL, nil)
	if err != nil {
		return "", err
	}
	if code >= 200 && code < 300 {
		var rel cnbRel
		if json.Unmarshal(raw, &rel) == nil && rel.ID != "" {
			return rel.ID, nil
		}
	} else if code != http.StatusNotFound {
		return "", fmt.Errorf("CNB GET release %s failed: HTTP %d: %s", tag, code, strings.TrimSpace(string(raw)))
	}

	createURL := fmt.Sprintf("%s/%s/-/releases", c.apiBase, repo)
	cCode, cRaw, err := c.doAPI(ctx, http.MethodPost, createURL, map[string]any{
		"tag_name":         tag,
		"name":             name,
		"body":             body,
		"draft":            false,
		"prerelease":       false,
		"make_latest":      "false",
		"target_commitish": "main",
	})
	if err != nil {
		return "", err
	}
	if cCode < 200 || cCode >= 300 {
		return "", fmt.Errorf("CNB POST release %s failed: HTTP %d: %s", tag, cCode, strings.TrimSpace(string(cRaw)))
	}
	var created cnbRel
	if json.Unmarshal(cRaw, &created) == nil && created.ID != "" {
		return created.ID, nil
	}
	code2, raw2, err := c.doAPI(ctx, http.MethodGet, getURL, nil)
	if err != nil || code2 < 200 || code2 >= 300 {
		return "", fmt.Errorf("CNB resolve created release %s failed (HTTP %d)", tag, code2)
	}
	var fetched cnbRel
	if err := json.Unmarshal(raw2, &fetched); err != nil || fetched.ID == "" {
		return "", fmt.Errorf("CNB release %s missing id", tag)
	}
	return fetched.ID, nil
}

func (c *cnbSyncClient) uploadFile(ctx context.Context, repo, releaseID, filePath, assetName string) error {
	info, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	if assetName == "" {
		assetName = filepath.Base(filePath)
	}
	reqURL := fmt.Sprintf("%s/%s/-/releases/%s/asset-upload-url", c.apiBase, repo, url.PathEscape(releaseID))
	code, raw, err := c.doAPI(ctx, http.MethodPost, reqURL, map[string]any{
		"asset_name": assetName,
		"size":       info.Size(),
		"overwrite":  true,
		"ttl":        0,
	})
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("CNB asset-upload-url failed (HTTP %d): %s", code, strings.TrimSpace(string(raw)))
	}
	var ticket struct {
		UploadURL string `json:"upload_url"`
		VerifyURL string `json:"verify_url"`
	}
	if err := json.Unmarshal(raw, &ticket); err != nil || ticket.UploadURL == "" || ticket.VerifyURL == "" {
		return fmt.Errorf("CNB invalid upload ticket for %s", assetName)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, ticket.UploadURL, f)
	if err != nil {
		return err
	}
	putReq.ContentLength = info.Size()
	putReq.Header.Set("Content-Type", "application/octet-stream")
	putResp, err := c.httpClient.Do(putReq)
	if err != nil {
		return err
	}
	putBody, _ := io.ReadAll(io.LimitReader(putResp.Body, 4096))
	_ = putResp.Body.Close()
	if putResp.StatusCode < 200 || putResp.StatusCode >= 300 {
		return fmt.Errorf("CNB COS PUT failed (HTTP %d): %s", putResp.StatusCode, strings.TrimSpace(string(putBody)))
	}

	verifyURL := ticket.VerifyURL
	if strings.HasPrefix(verifyURL, "/") {
		verifyURL = strings.TrimRight(c.apiBase, "/") + verifyURL
	}
	vCode, vRaw, err := c.doAPI(ctx, http.MethodPost, verifyURL, nil)
	if err != nil {
		return err
	}
	if vCode < 200 || vCode >= 300 {
		return fmt.Errorf("CNB verify upload failed (HTTP %d): %s", vCode, strings.TrimSpace(string(vRaw)))
	}
	return nil
}

func cmdSyncCNB(args []string) error {
	fs := flag.NewFlagSet("sync-cnb", flag.ContinueOnError)
	repo := fs.String("repo", "Yumouqianxia/AstralHub-Market", "CNB repository slug")
	tag := fs.String("tag", "", "release tag")
	name := fs.String("name", "", "release display title")
	notes := fs.String("notes", "", "release notes")
	assetName := fs.String("asset-name", "", "optional override asset filename")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token := strings.TrimSpace(os.Getenv("CNB_TOKEN"))
	if token == "" {
		return errors.New("CNB_TOKEN environment variable is required")
	}
	if strings.TrimSpace(*tag) == "" {
		return errors.New("-tag is required")
	}
	files := fs.Args()
	if len(files) == 0 {
		return errors.New("at least one file path is required")
	}
	title := strings.TrimSpace(*name)
	if title == "" {
		title = *tag
	}
	client := &cnbSyncClient{
		apiBase:    defaultCNBAPIBase,
		token:      token,
		httpClient: &http.Client{Timeout: 5 * time.Minute},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	relID, err := client.ensureRelease(ctx, strings.TrimSpace(*repo), strings.TrimSpace(*tag), title, strings.TrimSpace(*notes))
	if err != nil {
		return err
	}
	for _, fp := range files {
		override := ""
		if len(files) == 1 {
			override = strings.TrimSpace(*assetName)
		}
		if err := client.uploadFile(ctx, strings.TrimSpace(*repo), relID, fp, override); err != nil {
			return err
		}
		fmt.Printf("SYNCED_CNB tag=%s file=%s\n", *tag, filepath.Base(fp))
	}
	return nil
}
