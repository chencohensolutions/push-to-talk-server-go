// Package roads keeps the road data the phones plan their ways to a meeting point with (docs/roads.md; hen,
// 2026-12-31: the routes are worked out on each phone, which downloads the roads once from its own server). Once an
// hour the server looks for a newer "roads-<version>" release of its repository, which .github/workflows/roads.yml
// makes each month from OpenStreetMap, downloads its file into the roads folder and checks its SHA-256, as package
// apprelease does for the app. Enrolled phones read it at /roads/<version>. It is public data, the same for everyone:
// the server never learns where anyone is, only that a phone took the roads.
package roads

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/chencohensolutions/push-to-talk-server-go/auth"
)

// API is GitHub's API.
const API = "https://api.github.com"

// Every is how often the releases are read.
const Every = time.Hour

const (
	// maxAnswer bounds GitHub's answers (the list of releases, SHA256SUMS).
	maxAnswer = 8 << 20
	// maxFile bounds the road data: GitHub's own limit, and what a GraphQL Int holds.
	maxFile = 1<<31 - 1
	// downloadTime is the longest a download may take; one that is cut off starts over the next hour.
	downloadTime = 3 * time.Hour
	// stateFile, in the roads folder, says which file there is the road data.
	stateFile = "roads.json"
	tagPrefix = "roads-"
)

// version is what a release's version may be: it names a file here and a path for the phones.
var version = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.-]{0,63}$`)

// Data is one version of the road data: a tar of Valhalla's tiles.
type Data struct {
	Version string `json:"version"`
	Size    int64  `json:"size"`
	// SHA256 is lowercase hex.
	SHA256 string `json:"sha256"`
}

// Name is its file, in the release and in the roads folder.
func (d Data) Name() string { return tagPrefix + d.Version + ".tar" }

// Keeper follows the releases and keeps the newest road data.
type Keeper struct {
	// Repo is owner/name; API is GitHub's API, or a test server.
	Repo string
	API  string
	HTTP *http.Client
	dir  string

	// checking lets one Check run at a time.
	checking sync.Mutex
	mu       sync.RWMutex
	data     *Data
}

// Open is a keeper of repo's road data in the folder dir, with what is there already.
func Open(repo, dir string) (*Keeper, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k := &Keeper{Repo: repo, API: API, dir: dir}
	text, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	var d Data
	if err := json.Unmarshal(text, &d); err != nil || !version.MatchString(d.Version) {
		log.Printf("Road data: %s can't be read (%v); it is fetched again", stateFile, err)
		return k, nil
	}
	// Checked whole when it came; a file that was cut or is gone since is fetched again.
	if at, err := os.Stat(filepath.Join(dir, d.Name())); err == nil && at.Mode().IsRegular() && at.Size() == d.Size {
		k.data = &d
	}
	return k, nil
}

// Data is the road data there is, or nil: none yet, or the server doesn't follow it.
func (k *Keeper) Data() *Data {
	if k == nil {
		return nil
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.data == nil {
		return nil
	}
	d := *k.data
	return &d
}

// Run looks at start and every Every until ctx ends.
func (k *Keeper) Run(ctx context.Context) {
	ticker := time.NewTicker(Every)
	defer ticker.Stop()
	for {
		if _, err := k.Check(ctx); err != nil {
			log.Printf("Road data: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Check looks for a newer release once, and fetches it. What there is stays until the new file is whole and checked.
// It says whether there is new road data.
func (k *Keeper) Check(ctx context.Context) (bool, error) {
	k.checking.Lock()
	defer k.checking.Unlock()
	k.sweep()
	d, url, err := k.latest(ctx)
	if err != nil {
		return false, err
	}
	if have := k.Data(); have != nil && *have == d {
		return false, nil
	}
	log.Printf("Road data: downloading %s (%d MB)", d.Version, d.Size>>20)
	if err := k.fetch(ctx, d, url); err != nil {
		return false, fmt.Errorf("%s: %w", d.Name(), err)
	}
	text, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return false, err
	}
	if err := auth.WriteAtomic(filepath.Join(k.dir, stateFile), append(text, '\n'), 0o600); err != nil {
		return false, err
	}
	k.mu.Lock()
	k.data = &d
	k.mu.Unlock()
	log.Printf("Road data: %s is here", d.Version)
	return true, nil
}

// sweep deletes the files of older versions and of downloads that were cut off. The one before stays until the next
// look, for phones in the middle of it; Windows doesn't delete a file that is being read, so that is tried again then.
func (k *Keeper) sweep() {
	have := k.Data()
	files, err := filepath.Glob(filepath.Join(k.dir, tagPrefix+"*.tar*"))
	if err != nil {
		return
	}
	for _, f := range files {
		if have == nil || filepath.Base(f) != have.Name() {
			os.Remove(f)
		}
	}
}

// latest is the newest road data release, and its file's address. One without its file or its line in SHA256SUMS is
// left out: it may still be uploading.
func (k *Keeper) latest(ctx context.Context) (Data, string, error) {
	body, err := k.get(ctx, k.API+"/repos/"+k.Repo+"/releases?per_page=100")
	if err != nil {
		return Data{}, "", err
	}
	var releases []struct {
		Tag         string    `json:"tag_name"`
		Draft       bool      `json:"draft"`
		Prerelease  bool      `json:"prerelease"`
		PublishedAt time.Time `json:"published_at"`
		Assets      []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &releases); err != nil {
		return Data{}, "", fmt.Errorf("the releases: %w", err)
	}
	var newest Data
	var file, sums string
	var at time.Time
	for _, r := range releases {
		v, ok := strings.CutPrefix(r.Tag, tagPrefix)
		if !ok || !version.MatchString(v) || r.Draft || r.Prerelease || !r.PublishedAt.After(at) {
			continue
		}
		d := Data{Version: v}
		var tar, list string
		for _, a := range r.Assets {
			switch a.Name {
			case d.Name():
				tar, d.Size = a.URL, a.Size
			case "SHA256SUMS":
				list = a.URL
			}
		}
		if tar != "" && list != "" {
			newest, file, sums, at = d, tar, list, r.PublishedAt
		}
	}
	if file == "" {
		return Data{}, "", fmt.Errorf("%s has no roads-* release with its file and SHA256SUMS (yet)", k.Repo)
	}
	if newest.Size <= 0 || newest.Size > maxFile {
		return Data{}, "", fmt.Errorf("%s: %d bytes", newest.Name(), newest.Size)
	}
	if k.API == API && !(strings.HasPrefix(file, "https://") && strings.HasPrefix(sums, "https://")) {
		return Data{}, "", fmt.Errorf("%s isn't on https", newest.Name())
	}
	list, err := k.get(ctx, sums)
	if err != nil {
		return Data{}, "", err
	}
	if newest.SHA256 = sumOf(list, newest.Name()); newest.SHA256 == "" {
		return Data{}, "", fmt.Errorf("SHA256SUMS has no line for %s", newest.Name())
	}
	return newest, file, nil
}

// sumOf is the SHA-256 that a SHA256SUMS file (sha256sum's output) gives name, or "".
func sumOf(list []byte, name string) string {
	scanner := bufio.NewScanner(bytes.NewReader(list))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 || strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		sum := strings.ToLower(fields[0])
		if b, err := hex.DecodeString(sum); err == nil && len(b) == sha256.Size {
			return sum
		}
	}
	return ""
}

// fetch downloads d into the folder, under its own name only once it is whole and its SHA-256 is right.
func (k *Keeper) fetch(ctx context.Context, d Data, url string) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTime)
	defer cancel()
	resp, err := k.ask(ctx, url, &http.Client{})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	path := filepath.Join(k.dir, d.Name())
	part := path + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sum), io.LimitReader(resp.Body, d.Size+1))
	if err == nil {
		err = f.Sync()
	}
	if closed := f.Close(); err == nil {
		err = closed
	}
	if err == nil && n != d.Size {
		err = fmt.Errorf("%d bytes came, not %d", n, d.Size)
	}
	if err == nil && hex.EncodeToString(sum.Sum(nil)) != d.SHA256 {
		err = errors.New("its SHA-256 isn't the release's")
	}
	if err == nil {
		err = os.Rename(part, path)
	}
	if err != nil {
		os.Remove(part)
	}
	return err
}

func (k *Keeper) ask(ctx context.Context, url string, client *http.Client) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ptt-server")
	if k.HTTP != nil {
		client = k.HTTP
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp, nil
}

func (k *Keeper) get(ctx context.Context, url string) ([]byte, error) {
	resp, err := k.ask(ctx, url, &http.Client{Timeout: time.Minute})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxAnswer {
		return nil, fmt.Errorf("%s: over %d bytes", url, maxAnswer)
	}
	return body, nil
}

// ServeHTTP is /roads/<version>, for enrolled devices (serve.go, newMux): GET and HEAD, with Range, so a phone goes on
// with a download that was cut off. 404: the server has another version by now (or none), and the phone asks
// roadData again.
func (k *Keeper) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "GET or HEAD", http.StatusMethodNotAllowed)
		return
	}
	d := k.Data()
	if d == nil || strings.TrimPrefix(r.URL.Path, "/roads/") != d.Version {
		http.Error(w, "no such road data", http.StatusNotFound)
		return
	}
	f, err := os.Open(filepath.Join(k.dir, d.Name()))
	if err != nil {
		log.Printf("Road data: %v", err)
		http.Error(w, "no such road data", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("ETag", `"`+d.SHA256+`"`)
	http.ServeContent(w, r, "", time.Time{}, f)
}
