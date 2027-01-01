# Local `stream-server` fork notes

This directory is a local fork of `m7kor/stream-server` (based on `42d87f4`)
relied on by the desktop app through `[workspace.dependencies] stream-server`.
Upstream fixes do not ship through Cargo's cache, so keep the follow-up work
visible here when updating the vendor tree.

## Local behavior and hardening that must survive a re-import

- **Playback-only torrenting:** seeding is disabled/removed; engines pause when
  playback stops and idle engines are dropped after 90 seconds.
- **Access control:** loopback requests require the per-run `x-stremio-token`
  when embedded; standalone mode requires an explicit token.
- **Archive/cache safety:** extracted archive and cache sizes are bounded,
  path traversal is rejected, and the cache cleaner evicts unprotected files
  larger than the configured cache limit.
- **Remote URL guards:** SSRF/private address checks, redirect validation,
  bounded response sizes, and timeouts are enforced in the networking helpers.
- **Default cache budget:** new installs default to 4 GiB instead of 10 GiB.
- **Resource limits:** the legacy 800-connection default is normalized to a
  300-connection ceiling for lower memory/CPU pressure while streaming.
- **yt-dlp/ffmpeg helpers:** downloads are checksum/size checked and spawned
  hidden on Windows.

## Updating the fork

1. Re-apply the local changes in a clean upstream copy and compare with
   `git diff` from this fork.
2. Build the crate and run its tests:
   `cargo test --manifest-path vendor/stream-server/Cargo.toml --locked`.
3. Run the desktop app Stream Doctor and a playback smoke test (HTTP, torrent,
   archive/YouTube stream, cache cleanup).
4. Do not re-enable seeding or weaken token/SSRF checks without updating the
   security documentation and tests.
