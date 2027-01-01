# Embedding stream-server

`stream-server` is designed to be embedded in-process by desktop and mobile
clients (RustyStremio, stremio-native, stremio-android) as well as run as a
standalone binary.

```toml
[dependencies]
stream-server = { git = "https://github.com/m7kor/stream-server", package = "server", default-features = false, features = ["libtorrent"] }
```

Pick exactly one engine feature: `libtorrent` (default for the standalone
binary) or `librqbit`. Add `tray` only if you want the desktop tray/settings
shell; embedders should not enable it.

The `librqbit` backend is a pure-Rust fallback: it streams torrents and exposes
the same server API, but live session-setting updates and playback-focus
controls are no-ops because librqbit manages piece scheduling itself. Use
`libtorrent` when the host app needs dynamic torrent settings, detailed
playback priorities, or the playback-only idle pause behavior.

## Configuration

`ServerConfig::embedded()` is the embedding constructor. It is hermetic:

- binds `127.0.0.1` only (`allow_lan: false`)
- does not manage process globals (`manage_process_globals: false`)
- does not install logging or panic hooks (`init_logging: false`)
- does not provision FFmpeg (`setup_ffmpeg: false`)
- disables background network work (updater checks, SSDP discovery, memory
  sampler, local-addon scan)
- keeps the cache cleaner enabled
- never reads `STREMIO_SERVER_AUTH_TOKEN` / `STREMIO_SERVER_ALLOW_LAN` from the
  environment

Override only what you need:

```rust
use std::net::SocketAddr;

let cfg = stream_server::ServerConfig {
    // Port 0 asks the OS for a free port; handle.http_addr() returns the real one.
    http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
    config_dir: Some(config_dir),
    cache_dir: Some(cache_dir),
    auth_token: Some(per_run_token),
    ..stream_server::ServerConfig::embedded()
};
```

| Field | Embedded default | Notes |
|---|---|---|
| `http_addr` | `127.0.0.1:11470` | use port `0` to avoid conflicts with an installed Stremio |
| `https_addr` | `None` | optional TLS listener |
| `public_base_url` | `None` | base URL reported by `/` and logs |
| `config_dir` | OS config dir + `stremio-server` | `settings.json`, `logs/`, `localFiles/` |
| `cache_dir` | OS cache dir + `stremio-server` | torrent/stream download cache and archive extraction cache |
| `ffmpeg_dir` | `None` | directory with `ffmpeg`/`ffprobe` (`.exe` on Windows) applied to server probes, HLS transcoding and subtitle extraction; when unset they come from `PATH` |
| `auth_token` | `None` | pass a per-run random token; see below |
| `allow_lan` | `false` | requires `auth_token` |
| `enable_cache_cleaner` | `true` | evicts unprotected cache files beyond `cacheSize` |
| `graceful_shutdown_timeout` | 3 s | budget before dropping the server future |

`ServerConfig::binary_default()` is for the standalone binary only; it reads
the environment, enables FFmpeg setup, tray/desktop subsystems, and the
self-updater.

## Lifecycle

`start()` owns a dedicated thread and Tokio runtime and blocks until the
listener is bound (or startup fails). It is safe to call repeatedly in one
process (start → shutdown → start), which is how the desktop app restarts the
streaming engine after settings changes.

```rust
let handle = stream_server::start(cfg)?;
let base_url = format!("http://{}", handle.http_addr());

// ... hand base_url and the token to your HTTP client / player ...

handle.shutdown()?;                         // idempotent signal
let source = handle.join()?;                // waits for clean teardown
assert_eq!(source, Some(stream_server::ShutdownSource::External));
```

- `handle.http_addr()` — connectable address. If the config bound an
  unspecified address (`0.0.0.0`), this maps it to loopback; with port `0` it
  contains the ephemeral port chosen by the OS.
- `handle.bound_http_addr()` — address as bound (still unspecified if requested).
- `shutdown()` signals graceful shutdown and returns immediately; `join()`
  waits for background tasks to abort, the cache cleaner to stop, and the HTTP
  server to finish in-flight requests. After shutdown the engine drops the
  torrent session and FFmpeg children.
- The server never writes its per-run token to disk in embedded mode. Only
  standalone mode persists `<config_dir>/auth-token`.

Embedded mode is playback-only: seeding is not available (torrents pause when
playback stops, engines are removed after 90 seconds of inactivity).

## Authentication in embedded mode

Every route except the public read-only allowlist requires the token from
`ServerConfig::auth_token` (see [security.md](security.md) for the exact list).
Clients send it as `x-stremio-token: <token>` or `Authorization: Bearer <token>`.
CORS allows the header for loopback origins only.

Because the token is supplied directly to the HTTP client, players that receive
stream URLs from Stremio (`/{infoHash}/{fileIdx}`, `/stream/...`,
subtitles URLs) can use those URLs without a token: they are on the public
allowlist. Control routes (`/settings`, `/list`, `/create`, `/remove`,
diagnostics, cache, update, proxy, archives, casting) always require the token.

Changing `auth_token` between restarts is expected; each run should generate a
fresh random token (`rand` 32 bytes → hex/base64url, ≥ 32 characters).

## In-process router

For code that already lives in the same process, the HTTP listener can be
bypassed with the router built by the server:

```rust
let state = stream_server::GLOBAL_STATE
    .read()
    .map_err(|_| anyhow::anyhow!("GLOBAL_STATE poisoned"))?
    .clone()
    .ok_or_else(|| anyhow::anyhow!("stream-server is not initialized"))?;

let generation = stream_server::state_generation();
let router = stream_server::build_router(state);
// Cache `router` together with `generation`; rebuild when state_generation()
// changes (server start, security publish, shutdown).
```

Contract and caveats:

- `GLOBAL_STATE` and `build_router()` are available on Windows, macOS and
  Linux (the desktop targets). In-process dispatch is not part of the Android
  JNI path.
- `build_router(state)` captures the `SecurityConfig` that was active when the
  server started (`ACTIVE_SECURITY`). If the server is restarted, the security
  config and `AppState` are replaced; a cached router from the previous run is
  stale. Always associate the cached router with `state_generation()` and
  rebuild when the value changes.
- When dispatching requests in-process, provide loopback `Host`
  (`127.0.0.1:11470` or the real `handle.http_addr()`); the guard still applies
  token checks, Host validation, Origin validation and cross-site Fetch
  metadata checks exactly as for TCP requests.
- In-process requests have no socket peer. The local-only diagnostics routes
  (`/diagnostics/*`) and update routes (`/update/*`) treat a missing peer as
  loopback, so they work through `build_router()` once the token guard has
  accepted the request. Do not expose the router without that guard.
- Prefer in-process dispatch for control traffic (settings, logs, changelog,
  diagnostics export) to avoid loopback HTTP overhead and port conflicts; keep
  the TCP listener for players, browsers and external tools.

## Errors and shutdown

- `start()` returns an error if the port is already bound, FFmpeg setup fails
  (standalone only), or the runtime cannot be created. The error chain is
  preserved; `MissingFfmpegError` is exposed for UIs that want to show setup
  guidance.
- `shutdown()` returns an error only if the server already stopped; calling it
  twice is safe (the second call reports "server is already stopped").
- `join()` returns `Err` if the server thread panicked. Do not `unwrap()` it in
  UI paths; log and offer a restart.

## Diagnostics and settings contract

- `GET /settings` returns `ServerSettings` (camelCase JSON); `POST /settings`
  validates and persists it atomically to `settings.json`, then applies it.
  `seedingEnabled` is intentionally gone in this fork; old settings files that
  still contain it are accepted and the field is ignored.
- `GET /diagnostics/memory`, `/diagnostics/streams`, `/diagnostics/crashes`,
  `/diagnostics/logs`, `/diagnostics/logs/current`, `/diagnostics/export` back
  the desktop Reliability Monitor and Stream Doctor. Keep clients tolerant of
  additional JSON fields.
- `GET /update/changelog` and `/update/status` are usable without the
  standalone self-updater; embedded hosts should set `enable_update_exit:
  false` (the embedded default) so the server never exits the host process.
- `GET /cache/summary` and `POST /cache/purge` expose bounded cache inspection.

## Resource behavior to rely on

- Cache: new installs default to a **4 GiB** cache budget; files larger than
  the budget are evicted by the cache cleaner unless protected by an active
  download/stream. The cleaner re-checks active torrents immediately before
  deleting.
- Connections: default `btMaxConnections` is **300**; legacy `800` (old default)
  and `65535` (old unlimited) are normalized to 300 on load.
- Torrents: playback-only; idle engines unload after 90 seconds; completed
  torrents pause instead of seeding.
- Sessions: archive and NZB sessions expire after 2 hours; expired sessions
  are reaped every 60 seconds and capped at 64 entries each.
- Archive limits: remote archive download up to 4 GiB with per-chunk read
  timeout; extracted entry cap 8 GiB; path traversal rejected; local archives
  are only streamable through scanner-registered opaque keys.
- Subtitles: text subtitle reads are size-capped; `ASS`/`SSA` are supported.
- Transcoding: HLS segment transcodes are bounded to 12 concurrent FFmpeg
  processes; requests queue up to 30 seconds and then receive `503`. Casting
  and FTP streams are capped at 4 concurrent children each.

## Migrating a vendored copy

Hosts that previously vendored this server (for example RustyStremio's old
`vendor/stream-server/`) can drop the copy once they point their workspace at
this repository:

```toml
# before
# stream-server = { path = "vendor/stream-server/server", package = "server" }
stream-server = { git = "https://github.com/m7kor/stream-server", rev = "<commit>", package = "server", default-features = false, features = ["libtorrent"] }
```

- `default-features = false` avoids the standalone `tray` shell
  (`tao`/`tray-icon`/`settings-gui`/`open`/`image`).
- Keep `libtorrent` unless the host intentionally uses the `librqbit` fallback.
- Delete build scripts/docs that reference `vendor/stream-server` paths; the
  server crate name is still `server` (library `stream_server`).
- Update the host's check that diffs the vendored tree (if any) to a version
  pin or submodule if you still want local patching.

## Updating from upstream

This repository tracks `stremio-native/stream-server` plus the hardening that
was previously maintained inside RustyStremio's `vendor/stream-server`. When
merging upstream changes:

1. Keep the invariants above (no seeding, token rules, SSRF guards, limits).
2. Run the tests in CI and the desktop Stream Doctor/playback smoke test in
   RustyStremio.
3. Do not weaken token or SSRF checks without updating
   [security.md](security.md) and its tests.
