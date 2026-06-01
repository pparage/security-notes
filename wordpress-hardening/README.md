# WP Security Hardening

A single-file WordPress must-use/plugin that closes common information-disclosure and
abuse vectors. Drop-in, dependency-free, and fully filterable.

**License:** MIT

## Install

Copy `wp-security-hardening.php` into `wp-content/mu-plugins/` (recommended — always active,
cannot be disabled from the admin UI) or `wp-content/plugins/` and activate it.

## What it does

1. **CORS lockdown** — replaces WordPress's permissive REST CORS handling so the
   `Access-Control-Allow-Origin` header is only emitted for explicitly allowed origins.
   On a non-allowed origin, **no** ACAO header is sent.
2. **xmlrpc disabled** — turns off `xmlrpc.php` and clears all XML-RPC methods (kills
   pingback DDoS amplification and brute-force-over-XML-RPC).
3. **User-enumeration blocked** — removes the `/wp/v2/users` REST endpoints and (optionally)
   redirects `?author=N` / author archives to the home page.
4. **Version disclosure removed** — strips the WordPress `generator` meta/HTTP output and the
   `X-Powered-By` PHP header.
5. **Security headers** — `Strict-Transport-Security`, `X-Content-Type-Options`,
   `X-Frame-Options`, `Referrer-Policy`, and a configurable `Permissions-Policy`.
6. **Theme generator strip** — removes the Divi `et_add_theme_info` tag (harmless no-op on
   other themes); an optional output-buffer pass can strip any remaining generator tags.

## Configuration

Set allowed CORS origins in `wp-config.php`:

```php
define('WPSH_ALLOWED_ORIGINS', ['https://example.com', 'https://www.example.com']);
```

If unset, it defaults to the site's own `home_url()`. A wildcard `*` is never accepted
(it would be unsafe in combination with `Access-Control-Allow-Credentials: true`).

### Filters

| Filter | Default | Purpose |
|---|---|---|
| `wpsh_allowed_origins` | `[home_url()]` or `WPSH_ALLOWED_ORIGINS` | Allowed CORS origins |
| `wpsh_disable_users_endpoint` | `true` | Remove `/wp/v2/users` REST endpoints |
| `wpsh_block_author_archives` | `true` | 301 author archives to home (set `false` for multi-author blogs/magazines) |
| `wpsh_permissions_policy` | `camera=(), microphone=(), geolocation=(self)` | `Permissions-Policy` header value (empty string to omit) |
| `wpsh_strip_generator_buffer` | `false` | Enable full-page output-buffer generator strip (extra per-request cost) |

## Notes & caveats

- Removing the users endpoint can affect the block editor's author-assignment UI and plugins
  that read that endpoint. It is filterable if you need it back.
- `wpsh_block_author_archives` uses a **301** (permanent) redirect, which browsers/CDNs cache
  aggressively. Disable it on sites that legitimately use author archives.
- Test on staging first. Hardening that breaks legitimate functionality is its own kind of bug.
