package imagecache_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	ssrfguard "github.com/jeffersongoncalves/laravel-go-ssrf-guard"
	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"
	"go.laravel.com/storage"

	ic "github.com/jeffersongoncalves/laravel-go-image-cache"
)

func upstream(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("PNGDATA"))
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("alert(1)"))
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		case "/busy":
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/redirect":
			http.Redirect(w, r, "/a.png", http.StatusFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func newApp(t *testing.T) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{Packages: []laravel.Package{ic.New()}},
		laraveltest.FakeDisk("local"),
		laraveltest.Env(map[string]string{"SSRF_GUARD_ALLOW_PRIVATE": "true", "IMAGE_CACHE_FAILURE_TTL": "60"}))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestWarmsServesAndDedupes(t *testing.T) {
	base := upstream(t)
	client := newApp(t)
	ctx := client.Context()
	cache := ic.From(ctx).Cache("local", "og-images/")

	if fresh, err := cache.IsFresh(ctx, "one"); fresh || err != nil {
		t.Fatalf("fresh before warm = %v, %v", fresh, err)
	}
	if image, err := cache.Get(ctx, "one"); image != nil || err != nil {
		t.Fatalf("get before warm = %v, %v", image, err)
	}

	must(t, cache.Warm(ctx, "one", base+"/a.png"))
	if fresh, _ := cache.IsFresh(ctx, "one"); !fresh {
		t.Error("not fresh after warm")
	}
	image, err := cache.Get(ctx, "one")
	if err != nil || image == nil || string(image.Body) != "PNGDATA" || image.ContentType != "image/png" {
		t.Fatalf("image = %+v, %v", image, err)
	}

	// Fresh: no refetch even for a URL that would now fail.
	must(t, cache.Warm(ctx, "one", base+"/missing"))

	// Same bytes through a redirect: one blob, two pointers.
	must(t, cache.Warm(ctx, "two", base+"/redirect"))
	blob, _ := cache.BlobPath(ctx, "one")
	if !strings.HasPrefix(blob, "og-images/blobs/") {
		t.Fatalf("blob = %q", blob)
	}
	if two, _ := cache.BlobPath(ctx, "two"); two != blob {
		t.Errorf("two = %q", two)
	}
	client.Disk("local").AssertContents(blob, "PNGDATA")

	res, err := cache.Response(ctx, "one")
	if err != nil || res.Header.Get("Content-Type") != "image/png" || res.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("response = %+v, %v", res, err)
	}
	if ic.Placeholder().Header.Get("Content-Type") != "image/gif" {
		t.Error("placeholder type")
	}

	// Orphan blobs go, referenced ones stay.
	disk := storage.From(ctx).Disk("local")
	orphan := "og-images/blobs/" + strings.Repeat("a", 64)
	must(t, disk.Put(ctx, orphan, []byte("old")))
	if n, err := cache.Prune(ctx); n != 0 || err != nil {
		t.Errorf("prune young = %d, %v", n, err)
	}
	if n, err := cache.PruneOlderThan(ctx, 0); n != 1 || err != nil {
		t.Errorf("prune = %d, %v", n, err)
	}
	client.Disk("local").AssertMissing(orphan).AssertExists(blob)

	// A pointer whose blob vanished is dropped, so the next warm refetches.
	must(t, disk.Delete(ctx, blob))
	if image, err := cache.Get(ctx, "one"); image != nil || err != nil {
		t.Errorf("get without blob = %v, %v", image, err)
	}
	client.Disk("local").AssertMissing("og-images/one")
}

func TestFailuresAreNegativeCachedAndPrivateHostsBlocked(t *testing.T) {
	base := upstream(t)
	client := newApp(t)
	ctx := client.Context()
	cache := ic.From(ctx).Cache("local", "img")

	var notImage *ic.NotImageError
	if err := cache.Warm(ctx, "page", base+"/page"); !errors.As(err, &notImage) || notImage.ContentType != "text/html" {
		t.Errorf("page = %v", err)
	}
	if failed, _ := cache.RecentlyFailed(ctx, "page"); !failed {
		t.Error("page should be recently failed")
	}
	var recently *ic.RecentlyFailedError
	if err := cache.Warm(ctx, "page", base+"/a.png"); !errors.As(err, &recently) {
		t.Errorf("retry = %v", err)
	}

	var status *ic.StatusError
	if err := cache.Warm(ctx, "gone", base+"/missing"); !errors.As(err, &status) || status.Status != 404 {
		t.Errorf("missing = %v", err)
	}

	// Retry-After (7200) beats FailureTTL (60).
	if err := cache.Warm(ctx, "busy", base+"/busy"); !errors.As(err, &status) || status.Status != 429 {
		t.Errorf("busy = %v", err)
	}
	marker, err := storage.From(ctx).Disk("local").Get(ctx, "img/busy.failed")
	must(t, err)
	until, _ := strconv.ParseInt(strings.TrimPrefix(string(marker), "until:"), 10, 64)
	if until < time.Now().Unix()+7100 {
		t.Errorf("until = %d", until)
	}

	// Without AllowPrivate, 127.0.0.1 is refused and nothing is remembered.
	strict := ic.NewCache(ic.DefaultConfig(), "local", "img")
	var blocked *ssrfguard.BlockedError
	if err := strict.Warm(ctx, "local", base+"/a.png"); !errors.As(err, &blocked) {
		t.Errorf("strict = %v", err)
	}
	if failed, _ := strict.RecentlyFailed(ctx, "local"); failed {
		t.Error("blocked fetch was remembered")
	}
	client.Disk("local").AssertMissing("img/local.failed")
}
