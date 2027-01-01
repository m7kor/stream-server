# Stream Server

**Open-source torrent streaming engine — a hardened, embeddable alternative to Stremio's closed-source `server.js`.**

This repository is a fork of [stremio-native/stream-server](https://github.com/stremio-native/stream-server)
(originally by [perpetus](https://github.com/perpetus)) maintained by
[m7kor](https://github.com/m7kor). It is the streaming server embedded in
[RustyStremio](https://github.com/m7kor/RustyStremio) and also ships as a
standalone desktop server.

Built in Rust (Axum) with a pluggable torrent engine (`libtorrent` or pure-Rust
`librqbit`), FFmpeg-backed HLS transcoding, archive/NZB streaming, subtitle
handling, and a security model designed for embedded desktop apps.

---

## Highlights

- **Two torrent backends**: `libtorrent` (default, battle-tested C++) and
  `librqbit` (pure Rust fallback) behind one `enginefs` abstraction. The
  librqbit backend streams torrents but treats live torrent-setting updates
  and playback-focus controls as no-ops; use `libtorrent` for full behavior.
- **Playback-only lifecycle**: seeding is disabled in this fork. Idle torrent
  engines pause promptly and are removed after 90 seconds; downloads are
  bounded by the configured cache budget.
- **Embeddable in-process**: `ServerConfig::embedded()` + `start()` runs the
  server on its own thread and runtime, reports the bound address (including
  ephemeral ports), and shuts down cleanly. See [docs/embedding.md](docs/embedding.md).
- **Security-first defaults**: loopback-only binding, DNS-rebinding and
  cross-site request protection, per-run auth token, default-deny route
  allowlist, SSRF-guarded URL fetching with pinned DNS, bounded archive
  extraction, sanitized HLS playlists, and subprocess timeouts. See
  [docs/security.md](docs/security.md).
- **Streaming & media**: HTTP Range requests, HLS transcoding (`/hlsv2`),
  FFmpeg hardware-acceleration probing, subtitle extraction and proxying,
  read-only sidecar subtitles.
- **Beyond torrents**: RAR/ZIP/7Z/TAR/TGZ streaming, NZB/NNTP streaming,
  direct URL proxy, YouTube trailers via `yt-dlp`, local add-on catalog,
  Chromecast/SSDP casting helpers.
- **Operations**: `/diagnostics/*` logs and memory/stream snapshots, cache
  summary/purge API, `/update/*` with optional Ed25519 release signature
  verification (`STREMIO_UPDATE_PUBLIC_KEY` at build time).
- **RustyStremio compatibility**: this repository is the single source of
  truth for the server that RustyStremio embeds (`server-connector`,
  `core-env` in-process router, `state_generation()` cache invalidation).

---

## Quick start

```bash
# Standalone binary (default features: libtorrent + desktop tray)
cargo run --release -p server

# Headless, no tray
cargo run --release -p server -- --no-tray

# Pure-Rust backend, no desktop tray (e.g. servers or embedding)
cargo run --release -p server --no-default-features --features librqbit -- --no-tray
```

The server listens on `http://127.0.0.1:11470` by default (HTTPS `12470`).

### Standalone authentication

Standalone binaries generate a 256-bit token on first start and persist it in
`<config>/stremio-server/auth-token` (owner-only permissions on Unix). Every
route except the read-only playback/subtitle allowlist requires it:

```bash
curl -H "x-stremio-token: $(cat ~/.config/stremio-server/auth-token)" \
  http://127.0.0.1:11470/settings
# or: Authorization: Bearer <token>
```

- `STREMIO_SERVER_AUTH_TOKEN` — use a specific token instead of the persisted one.
- `STREMIO_SERVER_ALLOW_LAN=1` — bind `0.0.0.0` and require the token on every
  route except `/heartbeat` (ignored unless a token is configured).

Embedded callers pass their own per-run token via `ServerConfig::auth_token`.
Embedded configs never read these environment variables and never write the
token to disk.

---

## Embedding

```toml
[dependencies]
stream-server = { git = "https://github.com/m7kor/stream-server", package = "server", default-features = false, features = ["libtorrent"] }
```

```rust
let handle = stream_server::start(stream_server::ServerConfig {
    http_addr: ([127, 0, 0, 1], 0).into(),
    config_dir: Some(config_dir),
    cache_dir: Some(cache_dir),
    auth_token: Some(per_run_token),
    ..stream_server::ServerConfig::embedded()
})?;

let base_url = format!("http://{}", handle.http_addr());
// ... use the server ...
handle.shutdown()?;
handle.join()?;
```

Full contract (feature flags, lifecycle, router caching with
`state_generation()`, auth flow, diagnostics): [docs/embedding.md](docs/embedding.md).

### Cargo features

| Feature | Default | Effect |
|---|---|---|
| `libtorrent` | yes | libtorrent C++ backend via `bindings/libtorrent-sys` |
| `librqbit` | no | pure-Rust backend (select at least one engine) |
| `tray` | yes | desktop tray, `tao`, `tray-icon`, `settings-gui`; not needed by embedders |

Embedders should use `default-features = false` and pick the backend plus
`tray` only if they want the standalone desktop shell.

---

## Build requirements

- Rust stable (edition 2024).
- FFmpeg/ffprobe on `PATH` for HLS transcoding (not required for direct
  streaming or the `librqbit` minimal build; standalone enables ffmpeg setup).
- `libtorrent` backend: `libtorrent-rasterbar` + Boost headers, or on Windows
  the vcpkg triplet `x64-windows-v3-static-md-release` (see `.cargo/config.toml`
  and `vcpkg.json`). The `librqbit` backend needs no system torrent library.

```bash
# Linux (Debian/Ubuntu) for libtorrent
sudo apt install build-essential pkg-config libssl-dev libtorrent-rasterbar-dev libboost-all-dev

# Tests without the libtorrent C++ dependency
cargo test -p enginefs --no-default-features --features librqbit
cargo test -p server --no-default-features --features librqbit
```

---

## Documentation

- [Embedding guide](docs/embedding.md) — lifecycle, auth, router caching, feature flags.
- [Security model](docs/security.md) — trust boundaries, token, allowlist, SSRF, limits.
- [BitTorrent settings](docs/bittorrent-settings.md) — privacy, proxy, interface controls.
- [Changelog](CHANGELOG.md) — fork history and consolidated hardening work.

## API overview

- `GET /heartbeat`, `GET /stats.json`, `GET /network-info`, `GET /device-info`
- `GET|POST /settings` — runtime settings (JSON)
- `GET /list`, `GET|POST /create`, `GET /{infoHash}/create`, `GET /{infoHash}/remove`
- `GET|HEAD /{infoHash}/{fileIdx}` and `/stream/{infoHash}/{fileIdx}` — byte-range playback
- `GET /{infoHash}/{fileIdx}/subtitles.{vtt,srt,ass,ssa}`, `/subtitlesTracks`, `/opensubHash`
- `GET /hlsv2/...` — HLS playlists/segments and transcoding controls
- `GET /proxy?...`, `/proxy/...` — SSRF-guarded upstream fetch proxy
- `GET /rar|zip|7zip|tar|tgz/...`, `/nzb/...`, `/yt/{id}` — archive, Usenet, YouTube streams
- `GET /local-addon/...` — local library add-on
- `GET /cache/summary`, `POST /cache/purge`
- `GET /diagnostics/{memory,streams,crashes,logs,logs/current,export}`
- `GET|POST /update/...`

Routes outside the read-only public allowlist require the auth token whenever
one is configured. See [docs/security.md](docs/security.md).

## License

MIT — see [LICENSE](LICENSE). Upstream copyright and license notices are
preserved.
