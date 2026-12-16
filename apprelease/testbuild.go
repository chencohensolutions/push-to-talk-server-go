package apprelease

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

// TestBuildTag is the app's rolling prerelease of main's newest debug build (the app's build.yml).
const TestBuildTag = "debug-latest"

// TestBuildEvery is how often debug-latest is read. GitHub doesn't count an answer of "not modified" (the ETag)
// against the 60 requests an hour it allows without a token, so a few minutes costs little.
const TestBuildEvery = 2 * time.Minute

// TestBuilds follows debug-latest so that phones running a test build update within minutes of a merge to main
// (2026-12-12, hen: "can it happen instantly without periodic check"). When its APK changes, Announce is called: the
// server pushes app_update to the phones that registered as test builds (registerPush's testBuild), which then read
// debug-latest and install it. Other phones aren't pushed. The first build seen after a start isn't
// announced (phones look when the app opens and every hour).
type TestBuilds struct {
	// Repo is owner/name (DefaultRepo); API is GitHub's API, or a test server.
	Repo string
	API  string
	HTTP *http.Client
	// Announce is called with the new build's commit, and answers how many devices it tells.
	Announce func(commit string) int

	mu     sync.Mutex
	etag   string
	digest string
}

// Run reads debug-latest at start and every TestBuildEvery until ctx ends.
func (t *TestBuilds) Run(ctx context.Context) {
	ticker := time.NewTicker(TestBuildEvery)
	defer ticker.Stop()
	for {
		if _, err := t.Check(ctx); err != nil {
			log.Printf("Test builds: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Check reads debug-latest once and announces a build whose APK differs from the last one seen; it answers whether
// it announced one. No prerelease (404) or no APK on it yet is nothing to announce.
func (t *TestBuilds) Check(ctx context.Context) (bool, error) {
	api := t.API
	if api == "" {
		api = API
	}
	url := api + "/repos/" + t.Repo + "/releases/tags/" + TestBuildTag
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "ptt-server")
	req.Header.Set("Accept", "application/vnd.github+json")
	t.mu.Lock()
	etag := t.etag
	t.mu.Unlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	client := t.HTTP
	if client == nil {
		client = &http.Client{Timeout: time.Minute}
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified, http.StatusNotFound:
		return false, nil
	case http.StatusOK:
	default:
		return false, fmt.Errorf("%s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return false, err
	}
	if len(body) > maxAnswer {
		return false, fmt.Errorf("%s: over %d bytes", url, maxAnswer)
	}
	var gh struct {
		Commit string `json:"target_commitish"`
		Assets []struct {
			Name   string `json:"name"`
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &gh); err != nil {
		return false, fmt.Errorf("%s: %w", TestBuildTag, err)
	}
	digest := ""
	for _, a := range gh.Assets {
		if len(a.Name) > 4 && a.Name[len(a.Name)-4:] == ".apk" && a.Digest != "" {
			digest = a.Digest
		}
	}
	if digest == "" {
		return false, nil
	}
	t.mu.Lock()
	previous := t.digest
	t.digest = digest
	t.etag = resp.Header.Get("ETag")
	t.mu.Unlock()
	if previous == "" || previous == digest {
		return false, nil
	}
	short := gh.Commit
	if len(short) > 7 {
		short = short[:7]
	}
	told := 0
	if t.Announce != nil {
		told = t.Announce(gh.Commit)
	}
	log.Printf("Test builds: main's build at %s is out: told %d test-build devices (app_update)", short, told)
	return true, nil
}
