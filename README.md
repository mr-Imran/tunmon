# tunmon

[![ci](https://github.com/mr-Imran/tunmon/actions/workflows/ci.yml/badge.svg)](https://github.com/mr-Imran/tunmon/actions/workflows/ci.yml) [![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Monitors your tunnelled hostnames and tells you **why** each one is or isn't working.

![tunmon finds every tunnelled site, checks the whole path a visitor takes, and says what is wrong and how to fix it](docs/overview.svg)

<sub>Illustration with example data.</sub>

```
$ tunmon doctor
Connectors
  ● cloudflared tunnel 3f6c1d2e · 4 edge connections · fra08 ams04 · pid 4182 · cloudflared-app.service

Hostnames
  ● HEALTHY   app.example.com → http://localhost:3000  HTTP 200 · 120 ms
  ✖ DOWN      api.example.com → http://localhost:5000  HTTP 502 · 334 ms
      nothing is listening on port 5000 (origin http://localhost:5000)
      ✔ connector cloudflared has 4 edge connections via fra08, ams04 (pid 4182, cloudflared-app.service)
      ✔ dns       172.64.80.1, 104.16.132.229 (Cloudflare)  232 ms
      ✔ tcp       connected to 172.64.80.1:443  5 ms
      ✔ tls       valid certificate from Google Trust Services, 63 days left  9 ms
      ✖ edge      HTTP 502  334 ms
      ✖ origin    http://localhost:5000 refused the connection: nothing is listening on port 5000
      fix: Start the service that should be on http://localhost:5000, or correct the service URL for api.example.com in the tunnel config.
```

Linux only for now (x86_64 and ARM64, any distribution). No configuration is needed: tunmon finds your tunnels by itself.

## Install

```sh
curl -fsSL https://github.com/mr-Imran/tunmon/releases/latest/download/install.sh | sh
```

That is the only step. It needs no sudo and installs nothing else: tunmon is one self-contained program. The installer:

- downloads the build for your machine and verifies its checksum
- puts `tunmon` in `~/.local/bin`
- starts monitoring in the background (a systemd user service) that starts again at login
- adds tunmon to your application menu
- finds your tunnels and opens the window

Running it again upgrades in place and keeps your settings. To remove everything: `tunmon uninstall` (add `--purge` to delete settings and history too).

Without systemd (some containers, WSL), background monitoring is skipped; `tunmon gui` or `tunmon daemon` still work. The window uses Chrome, Chromium, Brave, Edge or Vivaldi if one is installed, and otherwise opens in your default browser.

## Commands

| Command | What it does |
| --- | --- |
| `tunmon doctor [HOST...]` | Check every hostname once and explain what is wrong. `-v` shows every check, `--json` for scripts. Exits 0 when all are healthy, 1 otherwise. |
| `tunmon list` | Show the tunnels and hostnames found on this machine. |
| `tunmon watch` | Re-check continuously in the terminal. |
| `tunmon daemon` | Monitor in the background: history, alerts, dashboard, metrics. |
| `tunmon update` | Install the latest release in place (`--check` only reports). The dashboard offers the same with one click. |
| `tunmon gui` | Open the dashboard in its own window. Starts monitoring itself if no daemon is running. `--install-launcher` adds tunmon to the application menu. |
| `tunmon status` | Ask the running daemon for the current state, with uptime and traffic. |
| `tunmon events` | Recent state changes. |
| `tunmon pause HOST... --for 2h` | Hold a site's alerts while you work on it (`--all` for every site, `--for forever` until resumed). Checks and history keep running. With no hostname, lists the pauses. |
| `tunmon resume HOST...` | Turn alerts back on before a pause ends (`--all` for every pause). |
| `tunmon forget HOST` | Stop tracking a hostname whose tunnel is gone. |
| `tunmon service install` | Run the daemon as a systemd user service (`uninstall`, `status`). |
| `tunmon config init` | Create `~/.config/tunmon/config.toml` with the defaults. |

## What gets checked

For every hostname, in the order a request travels:

1. **connector**: is the tunnel client running, and connected to the edge?
2. **dns**: does the hostname resolve, both locally and on public DNS, and does it point at the tunnel provider?
3. **tcp** and **tls**: can the public endpoint be reached, and is its certificate valid and not about to expire?
4. **edge**: what does a real request through the tunnel return, how fast, and is it really your app? An HTTP 200 that is an error page (`502 Bad Gateway`, a Python traceback, a PHP fatal error) or a web server's default page ("Welcome to nginx!") counts as down. Set `detect_error_pages = false` to turn that off, or say exactly what to expect with `expect_text` or `expect_json` (see [Configuration](#configuration)).
5. **origin**: does the local service answer when asked directly?

The first broken stage is reported as the cause, with a suggested fix. For example, a 502 from Cloudflare is reported as "nothing is listening on port 5000" when the origin refuses the connection, as "the service is returning HTTP 500" when the app itself fails, and as a likely `http://` vs `https://` mismatch when the app answers locally but not through the tunnel.

## How tunnels are found

- **cloudflared**: running processes are located through `/proc`, and their hostnames are read from the status endpoint every cloudflared serves on localhost. This works for tunnels managed in the Cloudflare dashboard, whose hostnames exist in no local file. `config.yml` is used as a fallback.
- **ngrok**: the agent's local API (`127.0.0.1:4040`).
- **Tailscale Funnel**: `tailscale serve status`. Only funnelled (public) entries are watched, not tailnet-only ones.
- **frp**: each running `frpc`'s config file (TOML, YAML, JSON or the older INI), with live proxy state from frpc's admin API when `webServer.port` is set. HTTP(S) proxies with `customDomains` and TCP proxies with `remotePort` are watched; `subdomain` proxies need a `[[target]]`, because the full name is only known to the server.
- **localtunnel**: `lt` processes started with `--subdomain`. Without one the address is random; add it as a `[[target]]`.
- **Caddy**: reverse-proxied sites from the admin API (`localhost:2019`).
- **nginx**: reverse-proxied sites from the running server's config, following `include`. Static sites, `server_name _`, IP addresses and local-only names (`.local`, `.lan`, `.internal`, `.test`) are skipped.
- **Anything else**: add `[[target]]` entries to the config.

When a tunnel and a web server both cover a hostname (cloudflared in front of nginx, say), it is listed once, under the tunnel. Each source can be turned off under `[discovery]` or in Settings.

Hostnames are remembered, so when a tunnel client stops, its hostnames are reported as down with the service to restart, instead of silently disappearing. They are dropped after `forget_after_days`, or with `tunmon forget`.

## The daemon

`tunmon daemon` checks every 30 seconds and serves, on `127.0.0.1:7878`:

- `/` a live dashboard with a bandwidth chart; opening a site shows its response times over the day, where the time goes, every check on the path, its certificate, addresses, tunnel and history
- `/api/status`, `/api/traffic`, `/api/site?host=…`, `/api/events`, `/api/history?host=…` JSON
- `/metrics` for Prometheus

A hostname changes state only after `fail_threshold` bad rounds in a row (default 2), so one dropped request does not page anyone. Recovery is reported immediately.

Alerts fire when a hostname goes down and when it recovers, and also:

- **slow sites**: when answers stay slower than `slow_alert_ms` (default 2000) for `slow_alert_minutes` (default 5). The alert says whether the app itself is slow or the delay is on the way to it.
- **traffic spikes**: when a tunnel or a site gets `traffic_spike_factor` (default 10) times its usual traffic within five minutes. "Usual" is a busy hour of the past week, learned over the first day; quiet sites must also pass a minimum (1 MB or 50 requests in five minutes) so a handful of visits never counts.

They are delivered by:

- desktop notification (`notify-send`)
- webhooks: Slack, Discord, or any endpoint that accepts JSON
- a shell command, with `TUNMON_HOST`, `TUNMON_STATE`, `TUNMON_PREVIOUS`, `TUNMON_CAUSE`, `TUNMON_SUMMARY` and `TUNMON_HINT` set

**Maintenance.** Pause a site's alerts while you work on it, with `tunmon pause app.example.com --for 1h` or the buttons in the site's detail view; Settings pauses every site at once. The site is still checked and its history kept; only the alerts wait. If it is still down when the pause ends, one alert says so. Pauses are kept across restarts.

## Traffic

The daemon samples each cloudflared connector every 2 seconds while the dashboard is open, and every 30 seconds otherwise, and reports:

- **bandwidth**: bytes per second coming in (requests, uploads) and going out (responses), plus requests per second
- **counters**: bytes and requests over the last 24 hours, and exact totals since each connector started

Things to know:

- **Per site**: tunmon reads the byte counters of every connection to each site's app from the kernel (the same source as `ss -ti`, readable by any user). Sites that point at the same app share one figure. Connections that open and close between two samples are missed, so short bursts read low; tunnels keep their connections to the app open, so this rarely matters. Sites behind a Unix socket or a container name cannot be measured.
- Per connector, the numbers come from cloudflared itself and cover all of its sites together.
- Byte counts need the QUIC protocol, cloudflared's default. A tunnel forced to HTTP/2 reports requests only.
- The 24-hour figures cover the time the daemon was running. Totals since connector start come from cloudflared and are always complete.
- tunmon's own checks are part of the traffic: one request per hostname per round.
- Per-connector traffic is only collected from cloudflared; the per-site figures work for every provider.

## The window

`tunmon gui` shows the dashboard as a desktop window, using an installed Chrome, Chromium, Brave, Edge or Vivaldi in app mode with its own profile. Without one of those it opens a tab in the default browser. If the daemon is not running, monitoring runs inside the window's process and stops when you close it; use `tunmon service install` to keep monitoring in the background.

## The dashboard

- **Sites**: every hostname with its state, and a detail view per site.
- **Tunnels**: traffic per tunnel, and **Start / Stop / Restart** buttons. These work for tunnels run by systemd (user services without a password, system services may ask for one). A tunnel started by hand can be stopped but not started again, because its command line usually holds the tunnel token, which tunmon never stores.
- **Resources**: CPU and memory for the machine, each tunnel, the local apps your sites point at (found by their port), and tunmon itself. Apps run by another user or in a container show their port but not their usage.
- **Maintenance**: pause a site's alerts for 30 minutes, an hour, four hours or until you resume them, from its detail view. Paused sites carry an "Alerts paused" tag; a pause of every site shows at the top of the page with a button to resume.
- **Settings**: check interval, alert rules, webhooks, which sites to watch, update checks, or the raw config file. Changes apply right away, and comments in the file are kept.
- **Updates**: once a day tunmon asks GitHub whether a newer release exists (turn it off in Settings). When there is one, the dashboard shows an update button; it downloads the release, verifies its checksum, replaces the program and restarts. Copies built from source update with git instead.

The API only answers requests addressed to `localhost` or an IP address, and actions are only accepted from the dashboard itself, so other websites open in your browser cannot read it or press its buttons.

## Footprint

Measured on a machine with 3 connectors and 11 hostnames, at the default 30-second interval: about 0.2% of one CPU core, 13 MB of memory, one thread. The dashboard stops polling while its window is hidden.

## Configuration

Optional. See [config.example.toml](config.example.toml) for every key. Common uses:

```toml
[alerts]
webhooks = ["https://hooks.slack.com/services/…"]

# Check a health endpoint instead of /
[[target]]
hostname = "api.example.com"
path = "/health"
expect_status = [200]
expect_json = "status=ok"       # or just a field that must be true: "checks.db"
headers = { Authorization = "Bearer …" }

# The page must contain this text
[[target]]
hostname = "app.example.com"
expect_text = "Sign in"

# Stop monitoring a hostname
[[target]]
hostname = "scratch.example.com"
ignore = true
```

`expect_text` and `expect_json` read the first 256 kB of the answer; JSON paths take dots and list positions (`nodes.0.up`). `headers` are sent with every check of that hostname, through the tunnel and to the local service; `Host` and the connection headers are set by tunmon and cannot be overridden.

Restart the daemon after changing the config.

## Privacy

Checks are plain GET requests to your own hostnames and local services. To tell a missing DNS record from a local resolver problem, hostnames are also looked up through Cloudflare's public DNS (`1.1.1.1`); set `public_dns = ""` to turn that off. History is stored in `~/.local/share/tunmon/tunmon.db`.

## Development

```sh
cargo test
cargo run -- doctor -v
```

Release builds are fully static (musl), so they run on any Linux regardless of its C library. Pushing a tag such as `v0.1.0` makes GitHub Actions build both architectures and publish them with `install.sh`. To build one locally:

```sh
rustup target add x86_64-unknown-linux-musl
cargo install cargo-zigbuild   # needs zig on PATH
cargo zigbuild --release --target x86_64-unknown-linux-musl
```

## Contributing

Contributions are welcome: bug reports, new diagnosis rules, support for more tunnel tools (Tailscale Funnel, frp, SSH tunnels), and ports to macOS and Windows. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## License

[MIT](LICENSE)
