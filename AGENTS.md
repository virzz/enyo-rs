# AGENTS

Guidance for Agent working in this repository.

## Overview

**Enyo** — Rust CLI toolkit ("Cyber Swiss Army Knife for Terminal") for security/encoding utilities: base encoding, hashing, JWT, gopher SSRF, git hack, etc.

## Architecture

Entry flow: `main.rs` → `App::try_parse()` → `app.run()` → tracing init → `Command::invoke()` → `Action::execute()`.

Core trait (`crates/core/src/core/action.rs`):

```rust
pub trait Action: Send + Sync {
    fn execute(&self) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;
}
```

Command registry: `build.rs` scans `crates/*/src/lib.rs` for `pub struct Cmd` and parses `//! @alias:` / `//! @about:` metadata to generate `src/cmds.rs`. External commands register via `package.metadata.enyo.external-commands`. **Never edit `src/cmds.rs`** — it is regenerated each build.

I/O (`crates/core/src/core/io.rs`): unified input with auto-detection — stdin (default), file (if path exists), or direct argument. The `Input` struct handles sources; output goes to stdout or a file via `-o`.

Project layout:

- `src/lib.rs` — `App` (clap Parser), logging init, dispatch
- `src/cmds.rs` — generated enum + dispatch
- `crates/core/` — `Action` trait, I/O, external command delegation
- `crates/*` — one library crate per built-in command
- `build.rs` — generates command enum + dispatch

### Adding a Subcommand

1. Create `crates/<name>/src/lib.rs` with `pub struct Cmd` (clap `Parser` derive)
2. Add `crates/<name>/Cargo.toml`; register it in workspace dependencies
3. Add `//! @alias:` / `//! @about:` doc comments at the file top
4. Implement `Action for Cmd`
5. Build script auto-registers it — no manual step
6. Directory names with special chars (e.g. `gh-mozhu`) are skipped by the build script
7. Write unit tests; clean up test artifacts
8. Run `cargo check; cargo clippy` and fix

## Conventions

Stack: Rust 2021, clap 4 (derive), tokio, anyhow, tracing + tracing-subscriber, serde + serde_json.

Naming: `snake_case` for functions/vars, `PascalCase` for types/traits, `SCREAMING_SNAKE_CASE` for constants; `_` prefix for unused vars; explicit imports, no wildcards.

Formatting: max line length 100; `cargo fmt` + `cargo clippy`; prefer enums over boolean flags; use `Option`/`Result`.

CLI: `///` doc comment on every arg as help text; use `env` attributes with sensible defaults; subcommand depth ≤ 3.

Output: errors → stderr, normal → stdout; `indicatif` for progress, `comfy-table` for tables; log via `tracing` (not `println!`).

Errors: return `anyhow::Result`, enrich with `anyhow::Context`, propagate with `?`; exit codes 0 = success, 1 = user error, 2 = system error.

Tests: `#[cfg(test)]` inline modules, `#[tokio::test]` for async; integration tests in `tests/` using `tempfile`; always clean up artifacts.

Performance: `rayon` for data parallelism; stream large files, prefer iterators over manual loops.

## Build Notes

- macOS builds need `OPENSSL_DIR=/opt/homebrew/` (set in Makefile)
- `rusqlite` uses the `sqlcipher` feature (requires system `libsqlcipher`)
- Cross-compilation targets (Darwin/Linux/Windows × x86_64/aarch64) are defined in Makefile
