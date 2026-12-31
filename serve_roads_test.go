package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/chencohensolutions/push-to-talk-server-go/auth"
)

// roadReleases is GitHub's API for one repository's releases, with road data among them.
type roadReleases struct {
	*httptest.Server
	mu       sync.Mutex
	releases []map[string]any
	files    map[string][]byte
	fetched  int
}

func newRoadReleases(t *testing.T) *roadReleases {
	t.Helper()
	f := &roadReleases{files: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/owner/server/releases", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		json.NewEncoder(w).Encode(f.releases)
	})
	mux.HandleFunc("GET /download/{name...}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, ".tar") {
			f.fetched++
		}
		w.Write(f.files[r.PathValue("name")])
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// publish adds a release of version with file, whose SHA256SUMS says sum ("": the right one).
func (f *roadReleases) publish(version, day string, file []byte, sum string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := "roads-" + version + ".tar"
	if sum == "" {
		sum = sha256Hex(file)
	}
	f.files[version+"/"+name] = file
	f.files[version+"/SHA256SUMS"] = []byte(fmt.Sprintf("%s  %s\n", sum, name))
	at := f.URL + "/download/" + version + "/"
	f.releases = append(f.releases, map[string]any{
		"tag_name": "roads-" + version, "published_at": day + "T03:00:00Z",
		"assets": []map[string]any{
			{"name": name, "browser_download_url": at + name, "size": len(file)},
			{"name": "SHA256SUMS", "browser_download_url": at + "SHA256SUMS", "size": 90},
		},
	})
}

func (f *roadReleases) downloads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetched
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// The server fetches the newest road data release, checks it, and hands it to enrolled phones, from any byte on.
func TestRoadDataIsKeptForThePhones(t *testing.T) {
	env := newTestEnv(t)
	releases := newRoadReleases(t)
	env.roads.API, env.roads.Repo = releases.URL, "owner/server"
	env.addUser(t, "hen")
	hen := env.phone(t, "hen")
	ctx := context.Background()

	asked := func(client *http.Client) string {
		return string(env.graphql(t, client, `{ roadData { version size sha256 } }`, nil).Data["roadData"])
	}
	get := func(client *http.Client, version, from string) (int, []byte) {
		req, _ := http.NewRequest(http.MethodGet, env.public.URL+"/roads/"+version, nil)
		if from != "" {
			req.Header.Set("Range", from)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}

	// None yet: a release of the server itself is no road data.
	releases.releases = append(releases.releases, map[string]any{"tag_name": "v1.0.0", "published_at": "2026-12-30T03:00:00Z"})
	if _, err := env.roads.Check(ctx); err == nil {
		t.Fatal("no road data release: want an error")
	}
	if got := asked(hen.client); got != "null" {
		t.Fatalf("before there is any: %s", got)
	}
	if status, _ := get(hen.client, "1", ""); status != http.StatusNotFound {
		t.Fatalf("before there is any: %d", status)
	}

	// The newest by its day, wherever it is in the list.
	first := bytes.Repeat([]byte("roads of January "), 5000)
	releases.publish("2027-01-02.2", "2027-01-02", first, "")
	releases.publish("2026-12-31.1", "2026-12-31", []byte("older"), "")
	if fresh, err := env.roads.Check(ctx); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	want := fmt.Sprintf(`{"version":"2027-01-02.2","size":%d,"sha256":"%s"}`, len(first), sha256Hex(first))
	if got := asked(hen.client); got != want {
		t.Fatalf("roadData: %s, want %s", got, want)
	}
	if status, body := get(hen.client, "2027-01-02.2", ""); status != http.StatusOK || !bytes.Equal(body, first) {
		t.Fatalf("the file: %d, %d bytes", status, len(body))
	}
	if status, body := get(hen.client, "2027-01-02.2", "bytes=70000-"); status != http.StatusPartialContent || !bytes.Equal(body, first[70000:]) {
		t.Fatalf("the rest of it: %d, %d bytes", status, len(body))
	}
	if fresh, err := env.roads.Check(ctx); err != nil || fresh || releases.downloads() != 1 {
		t.Fatalf("the same again: %v %v, %d downloads", fresh, err, releases.downloads())
	}

	// Nobody without a certificate.
	if status, _ := get(env.client(nil), "2027-01-02.2", ""); status != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", status)
	}
	if r := env.graphql(t, env.client(nil), `{ roadData { version } }`, nil); len(r.Errors) == 0 {
		t.Fatalf("anonymous roadData: %s", r.Data["roadData"])
	}
	// Only the road data can be read there.
	for _, path := range []string{"roads.json", "..%2Fusers.json", ""} {
		if status, _ := get(hen.client, path, ""); status != http.StatusNotFound {
			t.Fatalf("/roads/%s: %d", path, status)
		}
	}

	// One whose sum is wrong is not taken, and what there was stays.
	releases.publish("2027-02-02.3", "2027-02-02", []byte("not what was made"), sha256Hex([]byte("another")))
	if _, err := env.roads.Check(ctx); err == nil {
		t.Fatal("a wrong SHA-256: want an error")
	}
	if got := asked(hen.client); got != want {
		t.Fatalf("after a wrong one: %s", got)
	}

	// A newer one takes its place; the old file goes with the look after that.
	next := []byte("roads of March")
	releases.publish("2027-03-02.4", "2027-03-02", next, "")
	if fresh, err := env.roads.Check(ctx); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	if status, _ := get(hen.client, "2027-01-02.2", ""); status != http.StatusNotFound {
		t.Fatalf("the old version: %d", status)
	}
	if status, body := get(hen.client, "2027-03-02.4", ""); status != http.StatusOK || !bytes.Equal(body, next) {
		t.Fatalf("the new version: %d", status)
	}
	if _, err := env.roads.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(env.config.RoadsDir, "*.tar*")); len(files) != 1 {
		t.Fatalf("left in the folder: %v", files)
	}

	// A restart has it still; one that was cut short is fetched again.
	again := func() string {
		s, err := openServer(env.config)
		if err != nil {
			t.Fatal(err)
		}
		defer s.store.Close()
		if d := s.roads.Data(); d != nil {
			return d.Version
		}
		return ""
	}
	if got := again(); got != "2027-03-02.4" {
		t.Fatalf("after a restart: %q", got)
	}
	if err := os.Truncate(filepath.Join(env.config.RoadsDir, "roads-2027-03-02.4.tar"), 3); err != nil {
		t.Fatal(err)
	}
	if got := again(); got != "" {
		t.Fatalf("cut short: %q", got)
	}
}

// With road_data "none" there is none, and nothing at /roads/.
func TestRoadDataCanBeOff(t *testing.T) {
	env := newTestEnv(t, func(c *auth.AppConfig) { c.RoadData = "none" })
	env.addUser(t, "hen")
	hen := env.phone(t, "hen")
	if r := env.graphql(t, hen.client, `{ roadData { version } }`, nil); string(r.Data["roadData"]) != "null" || len(r.Errors) > 0 {
		t.Fatalf("roadData: %s %v", r.Data, r.Errors)
	}
	resp, err := hen.client.Get(env.public.URL + "/roads/1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/roads/: %d", resp.StatusCode)
	}
}
