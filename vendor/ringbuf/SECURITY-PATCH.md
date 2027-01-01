# Local security backport for ringbuf 0.4.8

This directory is `ringbuf` 0.4.8 from crates.io with a single backported
security fix, versioned `0.4.9` so it satisfies `librqbit-utp 0.7.0`'s
`ringbuf = "0.4.7"` requirement without vendoring librqbit-utp.

Advisory: **RUSTSEC-2026-0293** — double free/use-after-free in
`Consumer::skip` and `Consumer::clear` when an element's `Drop` panics.
Upstream fix: https://github.com/agerasev/ringbuf/pull/60 (released in 0.5.2).

Change applied to `src/traits/consumer.rs`:

- `Consumer::skip` now advances the read index through a drop guard that
  publishes exactly the items whose destructor finished (or unwind-started),
  so a panicking `Drop` can no longer leave already-dropped slots visible to
  the ring buffer destructor.
- `Consumer::clear` delegates to `skip(usize::MAX)`.
- `Copy`/no-drop item types take a fast path that advances the index without
  visiting elements.

`Cargo.toml` is adapted for vendoring (examples/benchmarks removed); the
library source and licenses are unchanged apart from the fix above.
