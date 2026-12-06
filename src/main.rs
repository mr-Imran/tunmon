mod alert;
mod check;
mod config;
mod content;
mod control;
mod diagnose;
mod discovery;
mod gui;
mod model;
mod monitor;
mod render;
mod resources;
mod server;
mod service;
mod setup;
mod sockdiag;
mod store;
mod traffic;
mod update;
mod util;

use anyhow::{bail, Context, Result};
use check::Checker;
use clap::{Parser, Subcommand};
use config::Config;
use model::{Snapshot, Verdict};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use store::Store;

#[derive(Parser)]
#[command(name = "tunmon", version, about = "Monitors your tunnelled hostnames and tells you why each one is or isn't working")]
struct Cli {
    /// Config file (default: ~/.config/tunmon/config.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install for this user: background monitoring, app menu entry, opens the window
    Setup {
        /// Don't open the window when done
        #[arg(long)]
        no_open: bool,
        /// Don't install background monitoring
        #[arg(long)]
        no_service: bool,
    },
    /// Remove everything `setup` installed
    Uninstall {
        /// Also delete settings and history
        #[arg(long)]
        purge: bool,
    },
    /// Check every tunnelled hostname once and explain what is wrong
    Doctor {
        /// Only hostnames containing one of these
        hosts: Vec<String>,
        #[arg(long)]
        json: bool,
        /// Show every check, also for healthy hostnames
        #[arg(short, long)]
        verbose: bool,
    },
    /// List the tunnels and hostnames found on this machine
    List {
        #[arg(long)]
        json: bool,
    },
    /// Re-check continuously in the terminal
    Watch {
        /// Seconds between rounds (default: interval_secs from the config)
        #[arg(short, long)]
        interval: Option<u64>,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Monitor in the background: history, alerts, dashboard, metrics
    Daemon,
    /// Show what the running daemon currently knows
    Status {
        #[arg(long)]
        json: bool,
        #[arg(short, long)]
        verbose: bool,
    },
    /// Check for a newer release and install it
    Update {
        /// Only report whether an update is available
        #[arg(long)]
        check: bool,
    },
    /// Open the dashboard in its own window
    Gui {
        /// Add tunmon to the desktop's application menu instead
        #[arg(long)]
        install_launcher: bool,
    },
    /// Recent state changes recorded by the daemon
    Events {
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: u32,
    },
    /// Pause alerts during maintenance; checks and history keep running.
    /// With no hostname, lists the pauses in place.
    Pause {
        /// Hostnames to pause
        hosts: Vec<String>,
        /// Every site
        #[arg(long)]
        all: bool,
        /// How long: 30m, 2h, 1d, or `forever` (until `tunmon resume`)
        #[arg(long = "for", value_name = "DURATION", default_value = "30m")]
        duration: String,
    },
    /// Turn alerts back on before a pause ends
    Resume {
        hosts: Vec<String>,
        /// Every pause
        #[arg(long)]
        all: bool,
    },
    /// Stop tracking remembered hostnames whose tunnel is gone
    Forget {
        /// Hostname, or part of one
        host: String,
    },
    /// Run the daemon as a systemd user service
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
    /// Show or create the config file
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Write the unit, enable it and start it
    Install,
    /// Stop, disable and remove the unit
    Uninstall,
    /// systemctl status for the unit
    Status,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Print where the config file lives
    Path,
    /// Create a commented config file with the defaults
    Init,
}

// One thread is plenty: the work is waiting on sockets. It also keeps
// memory down, since every extra runtime thread carries its own allocator arena.
fn main() -> ExitCode {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        // Helper threads only do DNS lookups; a few are enough, and idle
        // ones are released quickly.
        .max_blocking_threads(4)
        .thread_keep_alive(Duration::from_secs(2))
        .build();
    let runtime = match runtime {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tunmon: could not start: {e}");
            return ExitCode::from(2);
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("tunmon: {e:#}");
            ExitCode::from(2)
        }
    }
}

/// 0 when everything is healthy, 1 when something is not.
fn exit_for(verdicts: impl IntoIterator<Item = Verdict>) -> ExitCode {
    if verdicts.into_iter().all(|v| v == Verdict::Healthy) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// History is a convenience for one-shot commands; they work without it.
fn open_store_quietly() -> Option<Store> {
    Store::open_default().map_err(|e| eprintln!("tunmon: continuing without history: {e:#}")).ok()
}

fn config_cmd(action: ConfigCmd, path: PathBuf) -> Result<ExitCode> {
    match action {
        ConfigCmd::Path => println!("{}", path.display()),
        ConfigCmd::Init => {
            if path.exists() {
                bail!("{} already exists", path.display());
            }
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&path, config::EXAMPLE).with_context(|| format!("writing {}", path.display()))?;
            println!("Wrote {}", path.display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn run(cli: Cli) -> Result<ExitCode> {
    // Handled before the config is loaded: `config init` creates the file.
    let cmd = match cli.cmd {
        Cmd::Config { action } => return config_cmd(action, cli.config.unwrap_or_else(Config::default_path)),
        other => other,
    };
    let cmd = match cmd {
        Cmd::Setup { no_open, no_service } => {
            setup::setup(cli.config.as_deref(), setup::Options { open: !no_open, service: !no_service }).await?;
            return Ok(ExitCode::SUCCESS);
        }
        Cmd::Uninstall { purge } => {
            setup::uninstall(purge)?;
            return Ok(ExitCode::SUCCESS);
        }
        other => other,
    };
    let cfg = Arc::new(Config::load(cli.config.as_deref())?);
    let config_path = cli.config.clone().unwrap_or_else(Config::default_path);
    let style = render::Style::detect();

    match cmd {
        Cmd::Doctor { hosts, json, verbose } => {
            let store = open_store_quietly();
            let checker = Arc::new(Checker::new(cfg.clone())?);
            let (disc, mut reports) = monitor::run_cycle(&cfg, store.as_ref(), &checker).await;
            if !hosts.is_empty() {
                reports.retain(|r| hosts.iter().any(|h| r.id.contains(h.as_str())));
                if reports.is_empty() {
                    bail!("no hostname matches {}", hosts.join(", "));
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "connectors": disc.connectors, "hosts": reports }))?
                );
            } else {
                print!("{}", render::reports(&style, &disc.connectors, &reports, verbose));
            }
            if reports.is_empty() {
                return Ok(ExitCode::from(2));
            }
            Ok(exit_for(reports.iter().map(|r| r.verdict)))
        }

        Cmd::List { json } => {
            let store = open_store_quietly();
            let disc = discovery::discover(&cfg, store.as_ref()).await;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "connectors": disc.connectors, "routes": disc.routes }))?
                );
                return Ok(ExitCode::SUCCESS);
            }
            print!("{}", render::connectors(&style, &disc.connectors));
            if disc.routes.is_empty() {
                println!("No tunnelled hostnames found.");
            }
            let width = disc.routes.iter().map(|r| r.id().chars().count()).max().unwrap_or(0);
            for r in &disc.routes {
                let service = if r.service.is_empty() { "(no local origin)" } else { &r.service };
                let tag = if r.source == "discovered" { String::new() } else { format!("  [{}]", r.source) };
                println!("  {:<width$}  ->  {service}{tag}", r.id());
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Watch { interval, verbose } => {
            let store = open_store_quietly();
            let checker = Arc::new(Checker::new(cfg.clone())?);
            let every = Duration::from_secs(interval.unwrap_or(cfg.interval_secs).max(2));
            loop {
                let (disc, reports) = monitor::run_cycle(&cfg, store.as_ref(), &checker).await;
                // Clear the screen and redraw in place.
                print!("\x1b[H\x1b[2J{}", render::reports(&style, &disc.connectors, &reports, verbose));
                println!("\n  refreshing every {}s, Ctrl-C to quit", every.as_secs());
                tokio::select! {
                    _ = tokio::time::sleep(every) => {}
                    _ = tokio::signal::ctrl_c() => return Ok(ExitCode::SUCCESS),
                }
            }
        }

        Cmd::Daemon => daemon(cfg, config_path, false).await.map(|_| ExitCode::SUCCESS),

        Cmd::Update { check } => {
            let info = update::check().await;
            if let Some(e) = &info.error {
                bail!("could not check for updates: {e}");
            }
            let latest = info.latest.clone().unwrap_or_default();
            if !info.available {
                println!("tunmon {} is the latest version.", info.current);
                return Ok(ExitCode::SUCCESS);
            }
            println!("tunmon {latest} is available (you have {}).", info.current);
            if let Some(url) = &info.url {
                println!("What's new: {url}");
            }
            if check {
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(why) = &info.cannot_apply_reason {
                bail!("cannot update this copy: {why}");
            }
            let path = update::apply(&latest).await?;
            println!("Installed {latest} at {}.", path.display());
            if service::unit_path().exists() && service::available() {
                match std::process::Command::new("systemctl").args(["--user", "restart", "tunmon.service"]).status() {
                    Ok(s) if s.success() => println!("Restarted background monitoring."),
                    _ => println!("Restart background monitoring to finish: systemctl --user restart tunmon.service"),
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Status { json, verbose } => {
            let snap: Snapshot = daemon_get(&cfg, "/api/status").await?;
            if snap.generated_at == 0 {
                println!("The daemon has started but not finished its first round yet.");
                return Ok(ExitCode::from(1));
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print!("{}", render::snapshot(&style, &snap, verbose));
                if let Ok(view) = daemon_get::<traffic::TrafficView>(&cfg, "/api/traffic").await {
                    let text = render::traffic(&style, &view);
                    if !text.is_empty() {
                        print!("\n{text}");
                    }
                }
            }
            Ok(exit_for(snap.hosts.iter().map(|h| h.state)))
        }

        Cmd::Gui { install_launcher } => {
            if install_launcher {
                gui::install_launcher()?;
                return Ok(ExitCode::SUCCESS);
            }
            run_gui(cfg, config_path).await.map(|_| ExitCode::SUCCESS)
        }

        Cmd::Events { limit } => {
            let store = Store::open_default()?;
            let events = store.recent_events(limit)?;
            if events.is_empty() {
                println!("No state changes recorded yet.");
            }
            let now = util::now();
            for e in events.iter().rev() {
                println!(
                    "{:>4} ago  {}  {} -> {}  {}",
                    util::human_dur(now.saturating_sub(e.ts)),
                    e.host,
                    e.from.as_str(),
                    e.to.as_str(),
                    e.summary
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Pause { hosts, all, duration } => {
            let store = Store::open_default()?;
            let now = util::now();
            if hosts.is_empty() && !all {
                let paused = store.paused(now)?;
                if paused.is_empty() {
                    println!("No alerts are paused.");
                }
                for (host, until) in paused {
                    let who = if host == "*" { "every site" } else { host.as_str() };
                    match until {
                        store::PAUSED_FOREVER => println!("{who}: paused until resumed"),
                        t => println!("{who}: paused for another {}", util::human_dur(t.saturating_sub(now))),
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            let secs = parse_duration(&duration)?;
            let until = if secs == store::PAUSED_FOREVER { secs } else { now + secs };
            let targets = if all { vec!["*".to_string()] } else { hosts };
            for host in &targets {
                store.pause(host, until)?;
            }
            let who = if all { "every site".to_string() } else { targets.join(", ") };
            match secs {
                store::PAUSED_FOREVER => println!("Alerts paused for {who} until `tunmon resume`."),
                s => println!("Alerts paused for {who} for {}. Checks keep running.", util::human_dur(s)),
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Resume { hosts, all } => {
            let store = Store::open_default()?;
            if all {
                let n = store.resume_all()?;
                println!("{}", if n == 0 { "No alerts were paused.".to_string() } else { "All alerts are back on.".to_string() });
                return Ok(ExitCode::SUCCESS);
            }
            if hosts.is_empty() {
                bail!("name the sites to resume, or use --all");
            }
            for host in hosts {
                if store.resume(&host)? {
                    println!("Alerts for {host} are back on.");
                } else {
                    println!("{host} was not paused.");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Forget { host } => {
            let removed = Store::open_default()?.forget_matching(&host)?;
            if removed.is_empty() {
                bail!("no remembered hostname matches `{host}`");
            }
            for id in removed {
                println!("forgot {id}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Service { action } => {
            match action {
                ServiceCmd::Install => service::install()?,
                ServiceCmd::Uninstall => service::uninstall()?,
                ServiceCmd::Status => service::status()?,
            }
            Ok(ExitCode::SUCCESS)
        }

        Cmd::Config { .. } | Cmd::Setup { .. } | Cmd::Uninstall { .. } => unreachable!("handled above"),
    }
}

pub(crate) async fn daemon_alive(cfg: &Config) -> bool {
    let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(2)).no_proxy().build() else { return false };
    client.get(format!("http://{}/healthz", cfg.listen)).send().await.is_ok_and(|r| r.status().is_success())
}

/// Shows the dashboard window. When no daemon is running, one is started
/// inside this process and lives as long as the window does.
/// `30m`, `2h`, `1d`, `90s`, plain minutes, or `forever`.
fn parse_duration(text: &str) -> Result<u64> {
    let t = text.trim().to_ascii_lowercase();
    if matches!(t.as_str(), "forever" | "indefinitely" | "0") {
        return Ok(store::PAUSED_FOREVER);
    }
    let (num, unit) = t.split_at(t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len()));
    let n: u64 = num.parse().map_err(|_| anyhow::anyhow!("`{text}` is not a duration; try 30m, 2h, 1d or forever"))?;
    let secs = match unit.trim() {
        "s" | "sec" | "secs" => n,
        "" | "m" | "min" | "mins" => n * 60,
        "h" | "hour" | "hours" => n * 3600,
        "d" | "day" | "days" => n * 86_400,
        _ => bail!("`{text}` is not a duration; try 30m, 2h, 1d or forever"),
    };
    if secs == 0 || secs > 30 * 86_400 {
        bail!("pause for between a second and 30 days, or `forever`");
    }
    Ok(secs)
}

pub(crate) async fn run_gui(cfg: Arc<Config>, config_path: PathBuf) -> Result<()> {
    let url = format!("http://{}/", cfg.listen);
    let mut own_daemon = None;
    if !daemon_alive(&cfg).await {
        let mut task = tokio::spawn(daemon(cfg.clone(), config_path, true));
        let mut ready = false;
        for _ in 0..50 {
            tokio::select! {
                ended = &mut task => return ended?.and_then(|_| Err(anyhow::anyhow!("the monitor stopped right after starting"))),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            if daemon_alive(&cfg).await {
                ready = true;
                break;
            }
        }
        if !ready {
            bail!("the monitor did not start listening on {}", cfg.listen);
        }
        own_daemon = Some(task);
    }

    match (gui::open(&url)?, own_daemon) {
        (Some(window), daemon) => {
            let closed = tokio::task::spawn_blocking(move || gui::wait_closed(window));
            match daemon {
                Some(mut task) => {
                    println!(
                        "Monitoring runs while this window is open. For monitoring in the background: tunmon service install"
                    );
                    tokio::select! {
                        _ = closed => {}
                        _ = &mut task => {}
                    }
                    task.abort();
                    // The thread waiting for the window cannot be cancelled,
                    // and the runtime would wait for it: leave now, so a
                    // stopped monitor never lingers behind an open window.
                    std::process::exit(0);
                }
                None => {
                    let _ = closed.await;
                }
            }
        }
        (None, Some(task)) => {
            println!("Dashboard opened in your browser: {url}\nMonitoring runs until you press Ctrl-C.");
            task.await??;
        }
        (None, None) => println!("Dashboard opened in your browser: {url}"),
    }
    Ok(())
}

async fn daemon_get<T: serde::de::DeserializeOwned>(cfg: &Config, path: &str) -> Result<T> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).no_proxy().build()?;
    let url = format!("http://{}{path}", cfg.listen);
    let resp = client.get(&url).send().await.map_err(|_| {
        anyhow::anyhow!(
            "the daemon is not answering on {}. Start it with `tunmon daemon` or `tunmon service install`.",
            cfg.listen
        )
    })?;
    Ok(resp.error_for_status()?.json().await?)
}

/// Looks for a new release a minute after start and then once a day, and
/// tells the user once per new version.
async fn update_loop(config: Arc<RwLock<Arc<Config>>>, info: Arc<RwLock<update::UpdateInfo>>) {
    let mut told: Option<String> = None;
    tokio::time::sleep(Duration::from_secs(60)).await;
    loop {
        let cfg = config.read().unwrap_or_else(|e| e.into_inner()).clone();
        if cfg.check_updates {
            let found = update::check().await;
            if found.available && found.latest != told && cfg.alerts.desktop {
                told = found.latest.clone();
                let latest = found.latest.clone().unwrap_or_default();
                alert::desktop(&format!("tunmon {latest} is available"), "Open tunmon to update with one click.", false).await;
            }
            *info.write().unwrap_or_else(|e| e.into_inner()) = found;
        }
        tokio::time::sleep(Duration::from_secs(86_400)).await;
    }
}

async fn daemon(cfg: Arc<Config>, config_path: PathBuf, embedded: bool) -> Result<()> {
    use tokio::signal::unix::{signal, SignalKind};

    let store = Arc::new(Store::open_default()?);
    let shared: monitor::Shared = Arc::new(RwLock::new(Arc::new(Snapshot::default())));
    let config = Arc::new(RwLock::new(cfg.clone()));

    let listener = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("cannot listen on {} (is another tunmon daemon running?)", cfg.listen))?;
    println!("tunmon {}: checking every {}s, dashboard on http://{}/", env!("CARGO_PKG_VERSION"), cfg.interval_secs, cfg.listen);

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let (ctl_tx, mut ctl_rx) = tokio::sync::mpsc::channel::<server::Ctl>(8);
    let live: traffic::SharedTraffic = Arc::new(RwLock::new(Arc::new(traffic::TrafficView::default())));
    let usage: resources::SharedResources = Arc::new(RwLock::new(Arc::new(resources::ResourceView::default())));
    let watched = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let usage_watched = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut initial = update::UpdateInfo { current: update::CURRENT.into(), ..Default::default() };
    match update::target_path() {
        Ok(_) => initial.can_apply = true,
        Err(why) => initial.cannot_apply_reason = Some(why),
    }
    let update_info = Arc::new(RwLock::new(initial));

    let app = server::router(server::App {
        ctl: ctl_tx,
        config: config.clone(),
        config_path: config_path.clone(),
        update: update_info.clone(),
        resources: usage.clone(),
        embedded,
        shared: shared.clone(),
        traffic: live.clone(),
        watched: watched.clone(),
        usage_watched: usage_watched.clone(),
        store: store.clone(),
    });
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = stop_rx.changed().await;
            })
            .await;
    });
    let usage_task = tokio::spawn(resources::run(shared.clone(), usage_watched, usage));
    let update_task = tokio::spawn(update_loop(config.clone(), update_info));

    // Registered once, so a signal arriving mid-round is not lost.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut restart_into = None;

    // Each pass builds the checkers from the current settings; saving
    // settings in the dashboard starts a new pass without a restart.
    'generations: loop {
        let cfg = config.read().unwrap_or_else(|e| e.into_inner()).clone();
        let checker = Arc::new(Checker::new(cfg.clone())?);
        let sampler = tokio::spawn(traffic::run(cfg.clone(), shared.clone(), store.clone(), live.clone(), watched.clone()));
        let mut monitor = monitor::Monitor::new(cfg.clone(), store.clone(), checker, shared.clone());
        let mut ticker = tokio::time::interval(Duration::from_secs(cfg.interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let stop = loop {
            tokio::select! {
                _ = interrupt.recv() => break true,
                _ = terminate.recv() => break true,
                msg = ctl_rx.recv() => match msg {
                    Some(server::Ctl::Reload) => match Config::load(Some(&config_path)) {
                        Ok(new) => {
                            *config.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(new);
                            println!("tunmon: settings reloaded");
                            break false;
                        }
                        Err(e) => eprintln!("tunmon: keeping the old settings: {e:#}"),
                    },
                    Some(server::Ctl::Kick) => {
                        monitor.tick().await;
                        ticker.reset();
                    }
                    Some(server::Ctl::Restart(path)) => {
                        restart_into = Some(path);
                        break true;
                    }
                    None => break true,
                },
                _ = async {
                    ticker.tick().await;
                    monitor.tick().await;
                } => {}
            }
        };
        sampler.abort();
        if stop {
            break 'generations;
        }
    }

    println!("tunmon: shutting down");
    usage_task.abort();
    update_task.abort();
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    if let Some(path) = restart_into {
        println!("tunmon: restarting into {}", path.display());
        // Only returns if starting the new program failed.
        return Err(update::restart_into(&path));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn durations() {
        use super::{parse_duration, store::PAUSED_FOREVER};
        assert_eq!(parse_duration("30m").unwrap(), 1800);
        assert_eq!(parse_duration("2h").unwrap(), 7200);
        assert_eq!(parse_duration("45").unwrap(), 2700);
        assert_eq!(parse_duration("1 day").unwrap(), 86_400);
        assert_eq!(parse_duration("forever").unwrap(), PAUSED_FOREVER);
        assert!(parse_duration("soon").is_err());
        assert!(parse_duration("90d").is_err());
    }
}
