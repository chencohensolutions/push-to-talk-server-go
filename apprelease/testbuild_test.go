package apprelease

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestTestBuildsAnnounceANewBuildOnly(t *testing.T) {
	var mu sync.Mutex
	digest, commit, status := "sha256:aaaa", "383e734671dbeb355b2a8ee4a5c09f8b320c74d2", http.StatusOK
	var sawETag []string
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/repos/o/talk/releases/tags/debug-latest" {
			http.NotFound(w, r)
			return
		}
		sawETag = append(sawETag, r.Header.Get("If-None-Match"))
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		etag := `"` + digest + `"`
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		fmt.Fprintf(w, `{"tag_name":"debug-latest","target_commitish":%q,"assets":[{"name":"talk-debug.apk","digest":%q,"size":5}]}`, commit, digest)
	}))
	defer gh.Close()
	var told []string
	tb := &TestBuilds{Repo: "o/talk", API: gh.URL, Announce: func(c string) int { told = append(told, c); return 3 }}
	ctx := context.Background()
	check := func(want bool) {
		t.Helper()
		got, err := tb.Check(ctx)
		if err != nil || got != want {
			t.Fatalf("Check = %v, %v; want %v", got, err, want)
		}
	}
	check(false) // the first build seen after a start
	check(false) // not modified
	mu.Lock()
	digest, commit = "sha256:bbbb", "4444444444444444444444444444444444444444"
	mu.Unlock()
	check(true)
	check(false)
	mu.Lock()
	status = http.StatusNotFound
	mu.Unlock()
	check(false) // debug-latest is being replaced
	if len(told) != 1 || told[0] != "4444444444444444444444444444444444444444" {
		t.Fatalf("told %v", told)
	}
	if sawETag[1] != `"sha256:aaaa"` {
		t.Fatalf("the second read didn't send the ETag: %q", sawETag)
	}
}
