# Changelog

All notable changes to this fork of `stremio-native/stream-server` are
documented here. The format follows [Keep a Changelog](https://keepachangelog.com/);
versions before the consolidation have no tagged releases.

## Unreleased

### Changed — consolidation

- Merged the RustyStremio vendored `stream-server` patches back into this
  repository so there is a single source of truth for the embedded server.
  Content is byte-identical to the vendored tree (modulo line endings/BOM).

### Added — embedding contract

- `ServerConfig::embedded()` is documented as hermetic: loopback only, no
  process globals, no environment-derived security settings, no implicit
  network background work.
- `state_generation()` invalidation hooks on server start, security publish
  and shutdown for in-process router caches.
- `tray` Cargo feature (default on) isolates `tao`, `tray-icon` and
  `settings-gui`; embedders can build with `default-features = false` and only
  the engine feature they need.
- `docs/embedding.md`, `docs/security.md`, expanded README, and integration
  tests for embedded restart, auth enforcement and token non-persistence.

### Fixed / hardened

- In-process router dispatch no longer fails on `/diagnostics/*` or
  `/update/*`: those handlers use an optional peer extractor and treat
  in-process dispatch (already past the token/origin guard) as loopback.
- NNTP article retrieval is binary-safe (`read_until` with bounded lines) so
  non-UTF-8 yEnc payloads are no longer corrupted/rejected; the connection pool
  now times out instead of hanging forever, replaces failed connections, and
  rejects NZB sessions with no servers; yEnc `=yend` is only recognized at a
  line start; NZB filename lookup prefers exact matches.
- Archive playback from inside torrents now passes the actual file extension
  to the ZIP/7Z stream reader instead of the full internal path, and keeps an
  EngineFS stream-lifecycle guard alive for the reader so idle cleanup cannot
  evict/pause the torrent mid-playback.
- Proxy playlist rewriting no longer embeds `Authorization`/`Cookie` custom
  headers into rewritten segment URLs (they are still sent on the initial
  fetch); HLS routes validate info hashes before loading engines.
- Enginefs uses the same configured FFmpeg/FFprobe binaries as the server
  (`ServerConfig::ffmpeg_dir` / managed install directory), fixing HLS
  transcoding and embedded subtitle extraction when FFmpeg is auto-installed or
  not on `PATH`.
- Replacing a stale `yt-dlp` download works on Windows (old binary moved aside
  with rollback) and is covered by a test.
- Archive extraction readers receive an error when the writer is dropped
  without finishing instead of waiting forever.
- HLS segment transcodes are bounded by a global 12-slot semaphore; HTTPS
  certificate fetch has timeouts and writes the private key with mode `0600` on
  Unix; tracker settings reads no longer panic on current-thread runtimes;
  update staging validates checksum/signature asset names before path joins.
- Dependency security updates from `cargo audit`: `anyhow` 1.0.106,
  `crossbeam-epoch` 0.9.21, `ctutils` 0.4.9, `cxx`/`cxx-build`/`cxx-gen` 1.0.206,
  `event-listener` 5.4.2, `lru` 0.18.5, `pulldown-cmark` 0.13.6, `quinn-udp`
  0.5.16, `rustix` 1.1.7, `tokio` 1.54.2, `webbrowser` 1.2.9,
  `webpki-root-certs` 1.0.12, `zbus` 5.19.3. Tracker-list fetching is now
  bounded by time/response size and rejects non-HTTP schemes; `SystemTime`
  before the Unix epoch no longer panics.
- Casting/transcoding media URLs are pinned to validated IP addresses through a
  loopback `PinnedHttpProxy` passed to FFmpeg as `-http_proxy` (HTTPS uses
  CONNECT with the original hostname; HTTP requests are rewritten to
  origin-form); FTP/FTPS curl commands use `--resolve` with the validated
  addresses, and `ftps` defaults to port 990. This closes the DNS-rebinding
  TOCTOU window between validation and external-tool connection.
- Remote archive downloads stored in extension-less temp files now work:
  archive format is detected from magic bytes (ZIP/RAR/7Z/gzip/tar) with path
  extension fallback, fixing `/zip|rar|7z|tar|tgz/create` from HTTP URLs.
- Added an end-to-end integration test with a mock upstream covering settings,
  allowlist, HLS proxy rewrite + segment fetch, SRT→VTT subtitle proxy and
  remote ZIP archive create/stream over real TCP.
- `cargo audit`: `RUSTSEC-2026-0293` resolved by vendoring `ringbuf` 0.4.9 with
  the upstream panic-safety fix backported (`vendor/ringbuf`, patched via
  `[patch.crates-io]`; satisfies `librqbit-utp` 0.7.0's `^0.4` requirement).
  Result is now **0 vulnerabilities**; autocxx/autocxx-build upgraded to 0.32
  (removing atty/humantime build-time advisories) and the tray `image`
  dependency now enables only PNG. Remaining 12 advisories are unmaintained /
  upstream-blocked transitive crates (`glib` 0.18 via gtk3/tray, `chrono`,
  `paste`, `pin-utils`, `rustybuzz`, `ttf-parser`, `zbus_names`, `zvariant`,
  `bincode`, `proc-macro-error`, `crypto-hash`).
- Restored the `librqbit` engine feature: `enginefs` default features no longer
  leak `libtorrent` into `server --no-default-features`, and the librqbit
  backend now implements the server-facing constructors and no-op compatibility
  shims (dynamic session settings/focus remain libtorrent-only).
- Removed unused server/enginefs dependencies (`ico`, `yenc`, `rayon`,
  `bumpalo`, `serde_bencode`, `memmap2`, `thiserror`, `urlencoding`, `hex`) and
  made `open`/`image` optional under the `tray` feature.
- Embedded configs no longer fall back to `STREMIO_SERVER_AUTH_TOKEN` from the
  process environment; only `ServerConfig::binary_default()` reads it.
- Public-route allowlist accepts only the four supported subtitle formats
  (`vtt`, `srt`, `ass`, `ssa`).
- Standalone `auth-token` publication is race-safe: a concurrently created
  valid token is adopted instead of overwritten.
- Default-deny token allowlist for loopback requests (previously a path denylist).
- Archive/NZB session reaper and TTL/entry caps; bounded archive extraction.
- Cache cleaner evicts oversized unprotected files and re-checks active
  torrents immediately before deleting.
- Proxy root route (`/proxy/?d=...`) fixed and streaming reads use per-chunk
  timeouts instead of a total-request timeout.
- `btProxyPassword` moved to the OS keyring when available; settings writes
  are atomic.
- Windows child processes (FFmpeg/FFprobe/yt-dlp) use `CREATE_NO_WINDOW`.
- Update pipeline supports Ed25519-signed checksum files
  (`STREMIO_UPDATE_PUBLIC_KEY` at build time).
- Local addon catalog pagination/search bounded and executed outside the index
  lock.
- Dependency upgrades: `librqbit` 9.1, `zip` 9.10, `quick-xml` 0.43,
  `tao` 0.37, plus RustSec-driven updates.

### Removed

- Seeding support in the embedded/playback server: torrents pause when
  playback stops and idle engines are unloaded after 90 seconds.
- Default cache budget reduced from 10 GiB to 4 GiB; default
  `btMaxConnections` reduced from 800 to 300 (legacy values migrated on load).

## Earlier fork history (this repository, before consolidation)

- `bb4b307` security(server): apply audit hardening
- `42d87f4` feat(server): read-only sidecar subtitles, cache summary/purge API,
  wider libtorrent queue, libtorrent tail metadata prefetch
- `97ae127` fix(subtitles): loopback subtitle proxy without token; ASS/SSA
- `89383b2` fix(security,stability): info-hash validation, caps, HLS playlist
  sanitization, subprocess timeouts
- `eca528c` feat(security): explicit `proxyPrivateAllowlist` for LAN/Tailscale
- `e9558f8` security: HLSv2/probe SSRF, NZB/NNTP SSRF+CRLF, IP ranges, proxy
  content-type/gzip, subtitle read cap, archive 0-byte range, ffmpeg kill-on-drop
- `4c5753a` fix(security,streaming): child process lifetime, token redaction,
  proxy query URI, archive `ReadBuf::take`
- `a66f680` fix(settings): honor configured `cacheRoot` on startup with fallback
- `69defd9` security: audit findings C1, C2, H1–H6, M1–M5, M8; RustSec updates
- `ac79fd8` security: loopback-only CORS, Host/Origin checks, proxy SSRF/TLS
- `3b809ac` perf: stabilize libtorrent playback priority windows
- `95ba418` test: deterministic delayed HLS cleanup
