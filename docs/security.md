# Security model

`stream-server` is a local-first service. This document describes the trust
boundaries and the protections enforced by the current code.

## Trust boundaries

- **Loopback by default.** The standalone binds `127.0.0.1`; embedded servers
  bind loopback and ignore environment overrides. LAN binding requires
  `allow_lan`/`STREMIO_SERVER_ALLOW_LAN=1` **and** a non-empty auth token.
- **Every non-public route requires the auth token** whenever one is
  configured. With a token set, enforcement is **default-deny**: only an
  explicit allowlist of read-only playback/subtitle routes is reachable without
  it, so routes added in the future are protected automatically.
- **Standalone binaries always configure a token.** If
  `STREMIO_SERVER_AUTH_TOKEN` is unset, a 256-bit token is generated and
  persisted to `<config_dir>/auth-token` (mode `0600` on Unix). Embedded
  servers pass a per-run token through `ServerConfig::auth_token` and never
  write it to disk.
- **No process environment in embedded mode.** `SecurityConfig::from_server_config`
  uses only the provided `ServerConfig.auth_token`; it never falls back to
  `STREMIO_SERVER_AUTH_TOKEN`. Only `ServerConfig::binary_default()` reads
  environment variables.

## Request guard

Implemented in `local_security_guard` (`server/src/lib.rs`) as a middleware over
the whole router:

1. **Peer address**: when `ConnectInfo` is available (TCP listener), non-loopback
   peers are rejected with `403` unless `allow_lan` is true.
2. **Host allowlist** (loopback mode): `Host` must be `localhost`, a loopback IP
   literal, or `[::1]` with an optional port. Missing `Host` is rejected for TCP
   requests. This blocks DNS-rebinding attacks.
3. **Origin**: requests with an `Origin` header must be same-origin with the
   `Host` header (loopback only) or use the `stremio` scheme. Requests carrying
   `Sec-Fetch-Site: cross-site` or `same-site` are rejected with `403` (CSRF /
   cross-site fetch protection).
4. **Navigation guard**: browser navigations (`Sec-Fetch-Mode: navigate`) to
   control endpoints are rejected.
5. **Token**:
   - LAN peers (`allow_lan` and non-loopback) need the token for every route
     except `/heartbeat`.
   - Loopback peers need the token for every route **except** the public
     allowlist below.
   - Token comparison is constant-time.
   - Accepted headers: `x-stremio-token: <token>` or
     `Authorization: Bearer <token>`.

### Public (unauthenticated) allowlist

Only `GET`/`HEAD` requests match:

- `/`, `/heartbeat`, `/favicon.ico`, `/thumb.jpg`
- `/subtitles.vtt`, `/subtitles.{srt,ass,ssa}` (subtitle proxy)
- `/{infoHash}/{fileIdx}` and `/stream/{infoHash}/{fileIdx}` where `infoHash`
  is a valid 40-hex infohash and `fileIdx` is a `u32`
- `/{infoHash}/{fileIdx}/subtitles.{vtt,srt,ass,ssa}`

Everything else (`/settings`, `/list`, `/create`, `/{infoHash}/create`,
`/{infoHash}/remove`, `/peers`, `/hlsv2/*`, `/probe*`, `/tracks/*`, `/proxy*`,
`/ftp*`, `/casting*`, archives, `/nzb*`, `/yt*`, `/local-addon*`, `/cache*`,
`/diagnostics*`, `/update*`, `/stats.json`, `/network-info`, `/device-info`,
`/subtitlesTracks`, `/opensubHash*`, `/samples*`, downloader routes) requires
the token. The allowlist is unit-tested in `server/src/lib.rs`.

Note: `GET /{infoHash}/{fileIdx}` is intentionally public so players can open
stream URLs directly; it can trigger a torrent engine creation for a valid
infohash. It is reachable only from loopback and from same-origin browser
contexts.

## Embedded in-process router

`build_router(state)` uses the security configuration that was active when the
server started. It enforces the same guard as the TCP server. Cached routers
must be invalidated when `state_generation()` changes (see
[embedding.md](embedding.md)).

## Outbound network access

`server/src/net_security.rs` centralizes outbound HTTP/NNTP safety:

- Only `http`/`https` for the proxy and archive fetcher (NNTP is host/port
  validated separately).
- DNS resolution rejects loopback, private, link-local, multicast and other
  non-public ranges; hostnames/IPs are pinned to the validated socket
  addresses for the request (`resolve_to_addrs`), preventing DNS rebinding.
- Redirects are validated hop-by-hop (max 5) with method/header rewriting and
  the same address checks.
- `proxyPrivateAllowlist` (comma-separated hosts/CIDRs) explicitly permits
  private LAN/Tailscale targets for users who need them.
- Streaming responses use a per-chunk read timeout (`DEFAULT_STREAM_READ_TIMEOUT`)
  without capping total stream duration; JSON/API fetches keep a total timeout.
- Proxy requests restrict forwardable request/response headers to an allowlist,
  strip hop-by-hop headers, cap `Content-Type`/size handling, and redact tokens
  in logs.
- Subtitle reads and archive/ZIP/7Z/TAR extraction enforce size caps; archive
  paths are validated against traversal, and local archives are addressed by
  opaque scanner-issued keys instead of client-supplied filesystem paths.
- External media tools cannot re-resolve hostnames to private addresses:
  - Casting/transcoding passes `-http_proxy` pointing at a single-upstream
    loopback `PinnedHttpProxy` that connects only to the socket addresses
    validated by `validate_media_input_url` (plain HTTP requests are rewritten
    to origin-form and CONNECT is restricted to the validated host/port; TLS
    stays end-to-end with the original hostname).
  - FTP/FTPS streaming passes the validated addresses to curl via `--resolve`
    (IP-literal URLs skip DNS entirely).

## Subprocesses

- FFmpeg/FFprobe/yt-dlp children are spawned with `kill_on_drop(true)`,
  bounded output, and timeouts; on Windows they are created with
  `CREATE_NO_WINDOW` so no console flashes.
- FFmpeg/yt-dlp downloads are size-checked and (for FFmpeg) checksum-verified.
- HLS playlists produced by the server are sanitized before being served.

## Updates

- Release asset names are validated; downloads are size-capped and
  checksum-verified.
- If the binary is built with `STREMIO_UPDATE_PUBLIC_KEY` (64 hex chars,
  Ed25519 public key), `SHA256SUMS.txt` must carry a valid `SHA256SUMS.txt.sig`
  detached signature before an update is installed.
- Embedded hosts should keep `enable_update_exit: false` (default) so the
  server never terminates the host process.

## Local data at rest

- `settings.json` is written atomically (temp file + fsync + rename).
- `btProxyPassword` is stored in the OS keyring (Windows Credential Manager /
  Secret Service on Linux) when available and removed from `settings.json`;
  if the keyring is unavailable, the owner-only settings file is the fallback
  and a warning is logged.
- The standalone auth token file is written atomically with mode `0600` on
  Unix. On Windows it inherits the user profile ACL of the config directory.
- Logs redact auth headers/tokens.

## Reporting

Security reports should include reproduction steps and the affected route or
module. Please avoid publishing exploit details before a fix is available.
