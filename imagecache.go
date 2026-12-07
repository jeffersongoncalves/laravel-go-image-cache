// Package imagecache is an SSRF-safe fetch-and-persist cache for remote images on a Laravel
// for Go disk.
//
// Warm fetches the image through laravel-go-ssrf-guard (public addresses only, checked on
// dial and on every redirect, size capped), refuses anything that isn't image/*, and stores
// it content-addressed: the body once under <prefix>/blobs/<sha256>, a tiny JSON pointer under
// <prefix>/<key>. Failed fetches leave a <key>.failed marker so a dead upstream isn't hit on
// every request.
package imagecache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	ssrfguard "github.com/jeffersongoncalves/laravel-go-ssrf-guard"
	laravel "go.laravel.com"
	"go.laravel.com/storage"
	"go.laravel.com/web"
)

// Config holds the package settings.
type Config struct {
	Timeout      time.Duration // IMAGE_CACHE_TIMEOUT (seconds), default 8
	MaxRedirects int           // IMAGE_CACHE_MAX_REDIRECTS, default 3
	// FailureTTL is how long a transient failure (timeout, 5xx, 403, 429...) is remembered;
	// IMAGE_CACHE_FAILURE_TTL (seconds), default 3600. 0 = retry every time, ignore Retry-After.
	FailureTTL time.Duration
	// PermanentFailureTTL is how long a 404, 410, non-image or oversized answer is remembered;
	// IMAGE_CACHE_PERMANENT_FAILURE_TTL (seconds), default 7 days. 0 = retry every time.
	PermanentFailureTTL time.Duration
	MaxBytes            int64 // IMAGE_CACHE_MAX_BYTES, default 10 MiB, 0 = no limit
	AllowPrivate        bool  // SSRF_GUARD_ALLOW_PRIVATE (local development only)
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{Timeout: 8 * time.Second, MaxRedirects: 3, FailureTTL: time.Hour, PermanentFailureTTL: 7 * 24 * time.Hour, MaxBytes: 10 << 20}
}

// RecentlyFailedError: an earlier fetch failed and its negative-cache window hasn't run out.
type RecentlyFailedError struct{ Until time.Time }

func (e *RecentlyFailedError) Error() string {
	return "image fetch failed recently, retrying after " + e.Until.Format(time.RFC3339)
}

// StatusError: the upstream answered with a non-2xx status.
type StatusError struct{ Status int }

func (e *StatusError) Error() string {
	return fmt.Sprintf("image fetch failed with status %d", e.Status)
}

// NotImageError: the upstream answered with a Content-Type that isn't image/*.
type NotImageError struct{ ContentType string }

func (e *NotImageError) Error() string {
	return fmt.Sprintf("upstream is not an image: %q", e.ContentType)
}

// Image is a cached image.
type Image struct {
	Body        []byte
	ContentType string
}

type pointer struct {
	Blob string `json:"blob"`
	Type string `json:"type"`
}

// placeholder is a 1x1 transparent GIF.
var placeholder = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x01\x44\x00\x3b")

// Package holds the config; Cache builds one cache per use site.
type Package struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Package {
	cfg := DefaultConfig()
	for _, c := range configure {
		c(&cfg)
	}
	return &Package{configure: configure, config: cfg}
}

// Register reads IMAGE_CACHE_* and SSRF_GUARD_ALLOW_PRIVATE.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.Timeout = time.Duration(env.Int("IMAGE_CACHE_TIMEOUT", 8)) * time.Second
	cfg.MaxRedirects = env.Int("IMAGE_CACHE_MAX_REDIRECTS", cfg.MaxRedirects)
	cfg.FailureTTL = time.Duration(env.Int("IMAGE_CACHE_FAILURE_TTL", 3600)) * time.Second
	cfg.PermanentFailureTTL = time.Duration(env.Int("IMAGE_CACHE_PERMANENT_FAILURE_TTL", 7*86400)) * time.Second
	cfg.MaxBytes = int64(env.Int("IMAGE_CACHE_MAX_BYTES", int(cfg.MaxBytes)))
	cfg.AllowPrivate = env.Bool("SSRF_GUARD_ALLOW_PRIVATE", false)
	for _, c := range p.configure {
		c(&cfg)
	}
	p.config = cfg
	app.Services(p)
	return nil
}

// From resolves the registered package.
func From(ctx context.Context) *Package { return laravel.ServicesOf[*Package](ctx) }

// Cache returns a cache on the named disk under prefix, fresh for 24 hours.
func (p *Package) Cache(disk, prefix string) *Cache {
	return &Cache{disk: disk, prefix: strings.TrimRight(prefix, "/"), ttl: 24 * time.Hour, config: p.config}
}

// NewCache is Cache with cfg as is, without the framework's Register.
func NewCache(cfg Config, disk, prefix string) *Cache {
	return (&Package{config: cfg}).Cache(disk, prefix)
}

// Cache is one cache: a disk, a path prefix and a freshness TTL.
type Cache struct {
	disk, prefix string
	ttl          time.Duration
	config       Config
}

// WithTTL returns the cache with stored images fresh for ttl.
func (c *Cache) WithTTL(ttl time.Duration) *Cache {
	copied := *c
	copied.ttl = ttl
	return &copied
}

func (c *Cache) open(ctx context.Context) *storage.Disk { return storage.From(ctx).Disk(c.disk) }

// Path is the disk path a key is stored under.
func (c *Cache) Path(key string) string { return c.prefix + "/" + key }

func (c *Cache) blob(hash string) string { return c.Path("blobs/" + hash) }

// IsFresh reports whether the key is stored and not older than the TTL.
func (c *Cache) IsFresh(ctx context.Context, key string) (bool, error) {
	modified, err := lastModified(ctx, c.open(ctx), c.Path(key))
	return !modified.IsZero() && time.Since(modified) <= c.ttl, err
}

// Warm fetches and stores the image unless the stored copy is still fresh (then a no-op).
// A failure never touches an existing copy, so callers can still serve it: yesterday's
// image beats an error. A blocked URL (*ssrfguard.BlockedError) leaves no marker.
func (c *Cache) Warm(ctx context.Context, key, url string) error {
	disk := c.open(ctx)
	path := c.Path(key)
	if fresh, err := c.IsFresh(ctx, key); fresh || err != nil {
		return err
	}
	failedUntil, err := c.failedUntil(ctx, disk, path)
	if err != nil {
		return err
	}
	if time.Now().Before(failedUntil) {
		return &RecentlyFailedError{Until: failedUntil}
	}

	guard := ssrfguard.WithConfig(ssrfguard.Config{
		Timeout: c.config.Timeout, MaxRedirects: c.config.MaxRedirects, AllowedSchemes: []string{"http", "https"},
		AllowPrivate: c.config.AllowPrivate, MaxResponseSize: c.config.MaxBytes,
	})
	res, err := guard.Get(ctx, url)
	image, ttl, err := c.check(res, err)
	if err != nil {
		if ttl > 0 {
			until := time.Now().Add(ttl).Unix()
			if putErr := disk.Put(ctx, path+".failed", []byte("until:"+strconv.FormatInt(until, 10))); putErr != nil {
				return errors.Join(err, putErr)
			}
		}
		return err
	}

	// Content-addressed: the same image behind several URLs is stored once.
	sum := sha256.Sum256(image.Body)
	hash := hex.EncodeToString(sum[:])
	if err := disk.Put(ctx, c.blob(hash), image.Body); err != nil {
		return err
	}
	data, _ := json.Marshal(pointer{Blob: hash, Type: image.ContentType})
	if err := disk.Put(ctx, path, data); err != nil {
		return err
	}
	if !failedUntil.IsZero() {
		return disk.Delete(ctx, path+".failed")
	}
	return nil
}

// check returns the image, or the error plus how long to negative-cache it (0 = no marker).
func (c *Cache) check(res *ssrfguard.Response, err error) (Image, time.Duration, error) {
	var blocked *ssrfguard.BlockedError
	var tooLarge *ssrfguard.ResponseTooLargeError
	switch {
	case errors.As(err, &blocked) && !blocked.Redirect:
		return Image{}, 0, err
	case errors.As(err, &tooLarge):
		return Image{}, c.config.PermanentFailureTTL, err
	case err != nil:
		return Image{}, c.config.FailureTTL, err
	}
	if res.Status < 200 || res.Status > 299 {
		ttl := c.config.FailureTTL
		switch res.Status {
		case http.StatusNotFound, http.StatusGone:
			ttl = c.config.PermanentFailureTTL
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			ttl = c.retryAfterTTL(strings.TrimSpace(res.Header.Get("Retry-After")))
		}
		return Image{}, ttl, &StatusError{Status: res.Status}
	}
	// Usually proxied verbatim from our origin: text/html here would be stored XSS.
	contentType := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Type")))
	if !strings.HasPrefix(contentType, "image/") {
		return Image{}, c.config.PermanentFailureTTL, &NotImageError{ContentType: contentType}
	}
	return Image{Body: res.Body, ContentType: contentType}, 0, nil
}

// retryAfterTTL is FailureTTL raised to the upstream's Retry-After (seconds or HTTP date),
// capped at PermanentFailureTTL so a hostile header can't park a key forever.
func (c *Cache) retryAfterTTL(header string) time.Duration {
	ttl := c.config.FailureTTL
	if ttl == 0 || header == "" {
		return ttl
	}
	var retryAfter time.Duration
	if seconds, err := strconv.ParseInt(header, 10, 64); err == nil {
		retryAfter = time.Duration(seconds) * time.Second
	} else if at, err := http.ParseTime(header); err == nil {
		retryAfter = time.Until(at)
	}
	return max(ttl, min(retryAfter, max(ttl, c.config.PermanentFailureTTL)))
}

// RecentlyFailed reports whether the key's last fetch failed and its window hasn't run out.
func (c *Cache) RecentlyFailed(ctx context.Context, key string) (bool, error) {
	until, err := c.failedUntil(ctx, c.open(ctx), c.Path(key))
	return time.Now().Before(until), err
}

func (c *Cache) failedUntil(ctx context.Context, disk *storage.Disk, path string) (time.Time, error) {
	if c.config.FailureTTL == 0 && c.config.PermanentFailureTTL == 0 {
		return time.Time{}, nil
	}
	marker, err := read(ctx, disk, path+".failed", 64)
	if marker == nil {
		return time.Time{}, err
	}
	unix, err := strconv.ParseInt(strings.TrimPrefix(string(marker), "until:"), 10, 64)
	if err != nil {
		return time.Time{}, nil
	}
	return time.Unix(unix, 0), nil
}

// Get returns the stored image, or nil when the key was never warmed. A pointer whose blob
// is gone is deleted, so the next Warm fetches again.
func (c *Cache) Get(ctx context.Context, key string) (*Image, error) {
	disk := c.open(ctx)
	p, err := readPointer(ctx, disk, c.Path(key))
	if p == nil {
		return nil, err
	}
	body, err := read(ctx, disk, c.blob(p.Blob), 0)
	if err != nil {
		return nil, err
	}
	if body == nil {
		return nil, disk.Delete(ctx, c.Path(key))
	}
	return &Image{Body: body, ContentType: p.Type}, nil
}

// BlobPath is the disk path of the key's blob (<prefix>/blobs/<sha256>), "" when not warmed.
func (c *Cache) BlobPath(ctx context.Context, key string) (string, error) {
	p, err := readPointer(ctx, c.open(ctx), c.Path(key))
	if p == nil {
		return "", err
	}
	return c.blob(p.Blob), nil
}

// URL is the public URL of the key's blob, "" when not warmed or the disk has no URLs, so
// apps can redirect to a bucket or CDN instead of streaming the bytes.
func (c *Cache) URL(ctx context.Context, key string) (string, error) {
	blob, err := c.BlobPath(ctx, key)
	if blob == "" {
		return "", err
	}
	url, err := c.open(ctx).URL(ctx, blob)
	if err != nil {
		return "", nil
	}
	return url, nil
}

// Response is the stored image as a 200 with its type and nosniff, nil when not warmed.
func (c *Cache) Response(ctx context.Context, key string) (*web.Response, error) {
	image, err := c.Get(ctx, key)
	if image == nil {
		return nil, err
	}
	return imageResponse(image.Body, image.ContentType), nil
}

// Placeholder is a 1x1 transparent GIF, for an <img> you'd rather not answer with a 404.
func Placeholder() *web.Response { return imageResponse(placeholder, "image/gif") }

func imageResponse(body []byte, contentType string) *web.Response {
	return &web.Response{Status: http.StatusOK, Body: body, Header: http.Header{
		"Content-Type":           {contentType},
		"X-Content-Type-Options": {"nosniff"},
	}}
}

// Prune deletes blobs no key points at, older than an hour (so an in-flight Warm isn't
// raced). It scans the whole prefix: schedule it, don't call it per request.
func (c *Cache) Prune(ctx context.Context) (int, error) { return c.PruneOlderThan(ctx, time.Hour) }

// PruneOlderThan is Prune with a custom minimum age.
func (c *Cache) PruneOlderThan(ctx context.Context, age time.Duration) (int, error) {
	disk := c.open(ctx)
	blobDir := c.Path("blobs")
	referenced := map[string]bool{}
	for file, err := range disk.AllFiles(ctx, c.prefix) {
		if err != nil {
			return 0, err
		}
		if strings.HasPrefix(file, blobDir+"/") || strings.HasSuffix(file, ".failed") {
			continue
		}
		p, err := readPointer(ctx, disk, file)
		if err != nil {
			return 0, err
		}
		if p != nil {
			referenced[p.Blob] = true
		}
	}

	deleted := 0
	for blob, err := range disk.Files(ctx, blobDir) {
		if err != nil {
			return deleted, err
		}
		name := blob[strings.LastIndex(blob, "/")+1:]
		if referenced[name] {
			continue
		}
		modified, err := lastModified(ctx, disk, blob)
		if err != nil {
			return deleted, err
		}
		if time.Since(modified) >= age {
			if err := disk.Delete(ctx, blob); err != nil {
				return deleted, err
			}
			deleted++
		}
	}
	return deleted, nil
}

// lastModified is the zero time when the file is missing.
func lastModified(ctx context.Context, disk *storage.Disk, path string) (time.Time, error) {
	at, err := disk.LastModified(ctx, path)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	}
	return at, err
}

// read returns nil when the file is missing or over limit (0 = storage.MaxGet).
func read(ctx context.Context, disk *storage.Disk, path string, limit int64) ([]byte, error) {
	var body []byte
	var err error
	if limit > 0 {
		body, err = disk.GetWithLimit(ctx, path, limit)
	} else {
		body, err = disk.Get(ctx, path)
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, storage.ErrTooLarge) {
		return nil, nil
	}
	return body, err
}

// readPointer returns nil for anything that isn't a pointer (they are tiny JSON).
func readPointer(ctx context.Context, disk *storage.Disk, path string) (*pointer, error) {
	data, err := read(ctx, disk, path, 512)
	if data == nil {
		return nil, err
	}
	var p pointer
	if json.Unmarshal(data, &p) != nil || len(p.Blob) != 64 || strings.Trim(p.Blob, "0123456789abcdef") != "" {
		return nil, nil
	}
	return &p, nil
}
