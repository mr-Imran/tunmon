# Contributing to tunmon

Thanks for helping. Every kind of contribution is welcome: bug reports, ideas, docs, code.

## Good first areas

- **New diagnosis rules.** If tunmon gave you a vague or wrong answer, that is a bug worth reporting, with the `tunmon doctor -v --json` output (remove anything private first).
- **More tunnel tools.** Tailscale Funnel, frp, SSH reverse tunnels, localtunnel. Discovery lives in `src/discovery/`; each tool is one file.
- **macOS and Windows.** The Linux-specific parts are process and port lookup, the background service, notifications and app launching. See the open issues labelled `platform`.

## Getting set up

You need a stable Rust toolchain.

```sh
git clone https://github.com/mr-Imran/tunmon
cd tunmon
cargo test
cargo run -- doctor -v
```

`cargo run -- gui` opens the dashboard. The page is a single file, `assets/dashboard.html`, compiled into the binary, so rebuild after editing it.

## How the code is laid out

| File | What it does |
| --- | --- |
| `src/discovery/` | Finds tunnel clients and the hostnames they serve |
| `src/check.rs` | Probes one hostname: DNS, TCP, TLS, HTTP, the local service. Collects facts only |
| `src/diagnose.rs` | Turns facts into a verdict, a reason and a fix. Most behaviour changes belong here |
| `src/monitor.rs` | The check loop, state changes, alerts |
| `src/traffic.rs` | Bandwidth and request counters |
| `src/server.rs` | Dashboard, JSON API, Prometheus metrics |
| `src/setup.rs`, `src/service.rs`, `src/gui.rs` | Install, background service, desktop window |

## Pull requests

- Keep each PR to one change, and describe what it fixes and how you tested it.
- Add or update tests. Diagnosis rules have table-style tests in `src/diagnose.rs`; a new rule should come with one.
- Run `cargo test` and `cargo fmt` before pushing. CI runs the tests on every PR.
- tunmon aims to stay light: one small binary, low CPU and memory, no runtime dependencies. Mention it in the PR if a change adds a dependency or background work.
- Never include real hostnames, tunnel IDs, tokens or IP addresses in tests, logs or screenshots. Use `example.com` and made-up IDs.

## Releases

Maintainers push a tag such as `v0.2.0`; GitHub Actions builds static Linux binaries and publishes them with the installer.

## Conduct

Be kind and assume good intent. See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
