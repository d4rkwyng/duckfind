<p align="center">
  <img src="public/duck.gif" width="120" alt="DuckFind">
</p>

<h1 align="center">DuckFind</h1>

<p align="center"><i>The modern web, in plain HTML — for vintage browsers.</i></p>

DuckFind is a self-hosted web **search engine and article reader** for old computers.
It fetches modern, TLS-only, JavaScript-heavy web pages on the server and hands the
browser clean **HTML 3.2** — no CSS, no scripts — that renders on machines as old as a
System 7 Mac, a Windows 3.1 box, or an Apple II with a text browser.

It's a single-file-per-page PHP app with **zero dependencies** (no Composer, no
frameworks) — just PHP with the `curl`, `dom`, `gd`, and `mbstring` extensions.

Inspired by [FrogFind](https://frogfind.com) by Action Retro. DuckFind is an
independent implementation (none of FrogFind's code) that adds inline images,
low-colour/dithered image modes, a Wayback Machine reader, a sectioned news portal,
and SSRF hardening. Search results come from the [Brave Search API](https://brave.com/search/api/)
when a key is configured, with [DuckDuckGo](https://duckduckgo.com) as the fallback (or the
only backend without a key); DuckFind is not affiliated with Brave, DuckDuckGo or FrogFind.

## Features

- **Search** — Brave Search API results (DuckDuckGo as a fallback; `search_primary`
  switches the order, and without a Brave key it is DuckDuckGo only), reformatted as
  plain HTML, with pagination.
- **Reader** — any page distilled to readable HTML via a home-grown Readability-style
  extractor (semantic scoping, class/id hints, link-density penalty, junk stripping).
  Tables keep visible borders and cell spans; it honours `<base href>`, follows
  `rel=next` for multi-page articles, and detects anti-bot/JS challenge pages
  (offering a Wayback copy instead of rendering "Just a moment…").
- **Inline images** — an image proxy downscales JPEG/PNG/WebP/AVIF and re-encodes to
  **GIF** (the one format every old browser renders), with **grayscale** and **dithered
  black-&-white** modes for 1-bit displays. A 4000px DSLR photo becomes a 3 KB GIF.
- **Download proxy** — fetches a file over modern TLS and streams it to the browser over
  plain HTTP, so an old machine can grab software, drivers, and archives from HTTPS-only
  hosts it can't reach. Download links inside the reader route here automatically.
- **Recipe view** — pages with a `schema.org/Recipe` render as a clean ingredients +
  numbered-steps card instead of the usual life-story and ad-wall.
- **Wayback mode** — read any page as it existed in a past year. Images and links stay
  in the same era (temporal consistency). An era switcher lives in the reader
  toolbar. Archived pages default to an **original-layout** render — tables,
  `<font>`, and image-nav preserved (they were built for old browsers) — with a
  one-click toggle to reader mode. A sanitiser strips scripts/handlers/`style`/
  `javascript:` so the passed-through HTML is safe.
- **Plain-text mode** — `text/plain` output for terminal browsers (MacLynx) and the
  oldest machines.
- **PDF viewer** *(optional)* — read PDFs on a vintage browser: extracted text as
  plain HTML (default), or each page rasterised through the GIF pipeline
  (grayscale / 1-bit) with page navigation. Reader links to PDFs open here
  automatically. Needs `poppler-utils` on the host; absent, it offers a download
  link — so the PHP-only install still works.
- **News portal** — RSS/Atom feeds grouped into sections (World, Technology, Science,
  Gaming, …), merged and date-sorted into an illustrated headline "river" (thumbnail +
  title + summary, each opening in the reader). Thumbnails come from the feed, or the
  article's `og:image` when the feed carries none. The whole page is cached: fresh for
  an hour, then (under php-fpm) served stale for up to a day while it rebuilds after
  the response is sent.
- **Hacker News reader** — the HN front page as plain headlines, and any story's full
  **comment thread** rendered as nested HTML (`!hn`). The linked article opens in the
  reader; the discussion — normally client-side JavaScript and thus invisible to an old
  browser — comes through as indented, sanitised text via HN's keyless JSON API.
- **Maps** — OpenStreetMap street maps stitched server-side into a single GIF you can
  pan and zoom with plain links (colour, grayscale, or dithered 1-bit like the image
  proxy), plus **text driving directions** via OSRM — turn-by-turn on an Apple II.
- **Gopher gateway** — browse gopherspace (menus, text files, Veronica search) from
  any web browser, with the same SSRF discipline as the HTTP fetcher (port 70 only).
- **Guestbook** — flat-file with a moderation queue (`tools/guestbook.php` CLI);
  honeypot + per-IP limits keep the bots out. Each host keeps its own book.
- **Calculator & converter** — `!calc 2+2*(14-3)^2` (own parser, no `eval`),
  `!convert 26.2 mi to km` — length/weight/volume/data/temperature, plus live
  currency via ECB reference rates.
- **Classic-web search** — `!wiby term` searches [Wiby](https://wiby.me)'s index of
  hand-made, lightweight pages, and `!surprise` opens a random one in the reader.
- **Translator** — `!translate bonjour mon ami to english`: Microsoft Translator via
  DuckDuckGo's anonymizing proxy — no API key, and the visitor's address never
  reaches Microsoft. 28 languages, auto-detected source.
- **My Feeds** — a personal RSS reader with **no accounts**: your feed list is saved
  under a code (DDG-cloud-save style), stored server-side as a salted hash — no
  email, no recovery, nothing to log. Same code on any machine = same feeds.
- **Bang shortcuts** — `!ai question` (AI answer, if enabled), `!w term` (Wikipedia),
  `!wb url [year]` (Wayback), `!r url` (read), `!pdf url`, `!dl url` (download),
  `!hn` (Hacker News), `!weather place` (5-day forecast via Open-Meteo, with the US National Weather Service as a fallback for US places), `!map place`,
  `!dir a to b` (directions), `!gopher host`, `!ftp host/path/` (anonymous FTP),
  `!ebook title` (Project Gutenberg), `!wiby term` / `!surprise` (classic web),
  `!translate text to lang`, `!calc` / `!convert`, `!define word`, `!news`, `!feeds`, `!help` (shortcut list),
  and, where enabled, `!watch youtube-url` / `!ytsearch term` (video, see Requirements).
  Unknown bangs degrade to a search.
- **AI answers** *(optional, off by default)* — `!ai <question>` answers with Claude,
  rendered as plain HTML. Add an Anthropic API key to `config.php` to enable it; it
  stays off (and hidden) otherwise. Bounded by a per-IP rate limit **and** a hard
  site-wide daily cap, so the bill can't run away — max spend/day ≈ `ai_daily_cap` ×
  ~$0.0025 (Haiku). Calls go out with a plain `curl` POST — no new dependency.
- **Persistent settings** — a cookie-backed settings page: default to text-only,
  grayscale/dithered/ASCII-art images, a **larger text size** (for 800×600 and small screens),
  a **screen width** (640 px or wider, 512 px for the Mac Plus/SE/Classic, or handheld;
  guessed from the browser when unset), or a **dark theme** site-wide (e.g. a 1-bit compact Mac). All plain HTML `<font>`
  and `<body>` colour attributes, so it works on the oldest browsers.
- **Charset handling** — non-UTF-8 pages (Shift-JIS, windows-1251, …) are detected and
  converted; typographic characters are transliterated to ASCII for pre-Unicode browsers.
- **Privacy** — no logs of what anyone searches or reads: no web-server access logs,
  the disk cache is keyed by URL (never by visitor), and rate limiting stores only a
  salted hash of the address. A per-host `privacy_claims` flag gates the "no logs"
  statement so a self-hoster only makes the promise their setup actually keeps.
- **Disk cache** — pages, converted images, and feeds are cached to spare slow clients
  and to be polite to upstreams.

## Security

DuckFind fetches arbitrary user-supplied URLs, so it is hardened against
[SSRF](https://owasp.org/www-community/attacks/Server_Side_Request_Forgery):

- Resolves DNS itself and **rejects any non-public IP** — private ranges, loopback,
  link-local, cloud metadata (`169.254.169.254`), CGNAT/**Tailscale** (`100.64.0.0/10`),
  IPv4-mapped IPv6, and more.
- **Pins the connection to the validated IP** (defeats DNS rebinding) and re-validates
  every redirect hop.
- Allows only `http`/`https` (no `file://`, `gopher://`, …).
- Rate limiting keys on the client IP. Forwarded IP headers are spoofable, so
  DuckFind uses `REMOTE_ADDR` unless you list your proxy in `trusted_proxies`
  (config) — set that if you run behind Cloudflare/nginx, or a client could
  reset its own bucket at will.
- Optional **network-level flood protection** (see `examples/flood-protection.md`, with
  matching web-server timeouts in `examples/Caddyfile` / `examples/nginx.conf`): an
  nftables per-source new-connection rate meter and concurrent-connection caps, with
  escalating temporary bans (1h -> 24h -> 7d), plus a site-wide `page` rate bucket in
  the app so a flood of cheap requests can't pin the php-fpm pool. The timeouts are
  the main defence against many-host floods; the firewall is a backstop against one
  heavy source, sized so real visitors (even a NAT'd room of vintage machines) never
  trip it. Bans store offending addresses temporarily -- in kernel memory, with a
  timeout, no logging -- and normal visitors are never stored. Set `flood_protection` in `config.php` only if you run it;
  it gates the matching disclosure on `about.php`.
- Per-IP **rate limiting** (race-safe file locks), `robots.txt` disallowing the fetch
  endpoints, and `noindex` on reader pages so crawlers can't turn DuckFind into a
  fetch cannon.
- **Image decompression-bomb guard** — image dimensions are read from the header and
  rejected (>12 MP) before GD decodes the bitmap, so a tiny file declaring huge
  dimensions can't exhaust memory.
- Output is escaped/whitelisted (tag allow-list, attributes dropped, `javascript:`/
  `data:` URIs stripped), and the disk cache self-prunes so it can't grow unbounded.
- Security headers are emitted by PHP (`lib.php`), so every PHP-generated response
  carries them: `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and
  no framing by other sites (`X-Frame-Options`, CSP `frame-ancestors`). Static files the
  web server serves directly (GIFs, `robots.txt`) and errors the server generates itself
  don't, which is fine for these headers. Deliberately no HSTS, HTTPS redirect or
  `upgrade-insecure-requests`: plain HTTP must keep working for vintage browsers.

## Requirements

- PHP 8.0+ with `curl`, `dom`, `gd`, `mbstring`
- A web server that runs PHP (Caddy, nginx + php-fpm, Apache…)
- Outbound HTTPS access from the server
- *(optional)* `poppler-utils` for the PDF viewer — without it, PDFs get a download link
- *(optional)* `yt-dlp` at `/opt/ytdlp-venv/bin/yt-dlp` for `!ytsearch`, and a separate
  video-transcoding relay (`relay_url` / `relay_secret` in config; not part of this repo)
  for `!watch` — both stay hidden when absent

## Install

```sh
git clone https://github.com/d4rkwyng/duckfind.git /srv/duckfind
cd /srv/duckfind
cp config.example.php config.php     # then edit config.php
```

Point your web server's document root at **`public/`** (config.php stays one directory
up, outside the web root). See [`examples/`](examples/) for Caddy and nginx configs.

Make the cache directory writable by the web-server user (default:
`sys_get_temp_dir()/duckfind-cache`; set `cache_dir` in config.php).

**Serve over plain HTTP.** The whole point is reachability from browsers that can't do
modern TLS, so don't force HTTPS on the public hostname. (DuckFind does all the TLS work
server-side.)

## Configuration

Everything lives in `config.php` (see `config.example.php` for the full list):
site name, user-agent, cache directory, image sizes, per-IP rate limits, and the news
feed sections. No database.

## How it works

```
vintage browser ──HTTP/1.0, plain HTML── DuckFind (PHP) ──modern TLS/HTTP2── the web
```

The browser only ever speaks plain HTTP to DuckFind. DuckFind handles TLS, JavaScript-free
fetching, content extraction, image conversion, and character-set normalisation, then
emits minimal HTML the old browser can render.

## Caveats

- The DuckDuckGo fallback scrapes DuckDuckGo's HTML/lite endpoints, which are
  unofficial and can change, rate-limit or challenge (they did on 2026-11-12). The
  Brave Search API is paid per request ($5 per 1,000, $5 of credit a month); keep
  `brave_daily_cap` at a level you are happy to pay for.
- Wayback mode depends on the Internet Archive, which rate-limits heavily. DuckFind
  tries both its HTTP and HTTPS endpoints and caches aggressively, but a very
  image-heavy archived page can still hit the limit (images degrade to blank).
- JavaScript-rendered single-page apps have little server-rendered content to extract;
  they'll be sparse (as they are in any reader).

## Credits

- Inspired by **[FrogFind](https://frogfind.com)** by Action Retro.
- Search via the **[Brave Search API](https://brave.com/search/api/)** and **[DuckDuckGo](https://duckduckgo.com)**.
- Wayback reader via the **[Internet Archive](https://archive.org)**.

DuckFind is built with a combination of AI models, under d4rkwyng's direction,
with review and tests before release.

## License

[MIT](LICENSE)
