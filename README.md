![Laravel Go Image Cache](banners/laravel-go-image-cache.png)

# Laravel Go Image Cache

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-image-cache?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-image-cache/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-image-cache/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-image-cache/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-image-cache?style=flat-square)](LICENSE.md)

An SSRF-safe fetch-and-persist cache for remote images on a [Laravel for Go](https://go.laravel.com) disk:

- fetches through [laravel-go-ssrf-guard](https://github.com/jeffersongoncalves/laravel-go-ssrf-guard): public addresses only, checked on dial and on every redirect, size capped;
- refuses anything that isn't `image/*` (a proxied `text/html` would be stored XSS);
- stores content-addressed: the body once under `<prefix>/blobs/<sha256>`, a tiny JSON pointer under `<prefix>/<key>`;
- negative-caches failures with a `<key>.failed` marker, honouring `Retry-After`, so a dead upstream isn't hit on every request;
- a failure never touches an existing copy: yesterday's image beats an error.

Go port of [jeffersongoncalves/laravel-image-cache](https://github.com/jeffersongoncalves/laravel-image-cache).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-image-cache
```

```go
import imagecache "github.com/jeffersongoncalves/laravel-go-image-cache"

laravel.Options{
	Packages: []laravel.Package{imagecache.New()},
}
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `IMAGE_CACHE_TIMEOUT` | `8` | Seconds per fetch |
| `IMAGE_CACHE_MAX_REDIRECTS` | `3` | |
| `IMAGE_CACHE_FAILURE_TTL` | `3600` | Seconds a transient failure (timeout, 5xx, 403, 429...) is remembered; `0` = retry every time |
| `IMAGE_CACHE_PERMANENT_FAILURE_TTL` | `604800` | Seconds a 404, 410, non-image or oversized answer is remembered |
| `IMAGE_CACHE_MAX_BYTES` | `10485760` | `0` = no limit |
| `SSRF_GUARD_ALLOW_PRIVATE` | `false` | Local development only |

## Usage

Build one cache per use site: a disk, a prefix and a freshness TTL (24 hours by default).

```go
avatars := imagecache.From(r).Cache("public", "avatars").WithTTL(7 * 24 * time.Hour)

func avatar(r *web.Request) *web.Response {
	key := r.PathValue("user")
	_ = avatars.Warm(r, key, avatarURL(key)) // no-op while fresh
	if res, _ := avatars.Response(r, key); res != nil {
		return res // 200, its type, X-Content-Type-Options: nosniff
	}
	return imagecache.Placeholder() // 1x1 transparent GIF
}
```

Other methods: `Get` (`*Image{Body, ContentType}`), `IsFresh`, `RecentlyFailed`, `BlobPath`, `URL` (the blob's public URL, to redirect to a bucket or CDN), `Prune` / `PruneOlderThan` (delete orphan blobs; schedule it).

`Warm` errors:

- `*RecentlyFailedError{Until}`: the last fetch failed and its window hasn't run out;
- `*StatusError{Status}`, `*NotImageError{ContentType}`;
- the guard's errors (`*ssrfguard.BlockedError`, `*ssrfguard.TooManyRedirectsError`, `*ssrfguard.ResponseTooLargeError`), transport and storage errors. A blocked URL leaves no marker.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
