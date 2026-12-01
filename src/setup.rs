//! One-step install and uninstall: `tunmon setup` puts the binary in place,
//! starts monitoring in the background, adds the app to the menu, finds the
//! tunnels and opens the window. Nothing else needs installing.

use crate::config::{self, Config};
use crate::{discovery, gui, service, util};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

pub fn bin_dir() -> PathBuf {
    util::home().join(".local/bin")
}

pub fn installed_path() -> PathBuf {
    bin_dir().join("tunmon")
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Copies the running binary into ~/.local/bin. Writes to a temporary file
/// first and renames it, so upgrading over a running copy is safe.
fn place_binary() -> Result<PathBuf> {
    let me = std::env::current_exe().context("locating the tunmon binary")?;
    let target = installed_path();
    if same_file(&me, &target) {
        return Ok(target);
    }
    std::fs::create_dir_all(bin_dir())?;
    let tmp = bin_dir().join(".tunmon.new");
    std::fs::copy(&me, &tmp).with_context(|| format!("copying to {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, &target).with_context(|| format!("installing {}", target.display()))?;
    Ok(target)
}

fn on_path(dir: &Path) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| same_file(&d, dir) || d == dir))
}

pub struct Options {
    pub open: bool,
    pub service: bool,
}

pub async fn setup(cfg_path: Option<&Path>, opts: Options) -> Result<()> {
    if is_root() {
        bail!("run setup as your normal user, not with sudo: tunmon installs for your account only and needs no admin rights");
    }
    let ok = |what: &str| println!("  ✔ {what}");
    let note = |what: &str| println!("  – {what}");
    println!("Setting up tunmon {}\n", env!("CARGO_PKG_VERSION"));

    let exe = place_binary()?;
    ok(&format!("Installed {}", exe.display()));

    let cfg_file = cfg_path.map(Path::to_path_buf).unwrap_or_else(Config::default_path);
    if cfg_file.exists() {
        ok(&format!("Kept your settings in {}", cfg_file.display()));
    } else {
        if let Some(dir) = cfg_file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&cfg_file, config::EXAMPLE).with_context(|| format!("writing {}", cfg_file.display()))?;
        ok(&format!("Wrote default settings to {}", cfg_file.display()));
    }
    let cfg = Config::load(Some(&cfg_file))?;

    let mut background = false;
    if !opts.service {
        note("Skipped background monitoring (--no-service)");
    } else if service::available() {
        match service::install_for(&exe) {
            Ok(()) => {
                background = true;
                ok("Monitoring now runs in the background and starts when you log in");
                if service::enable_linger() {
                    ok("It keeps running after you log out and starts at boot");
                }
            }
            Err(e) => note(&format!("Could not start background monitoring: {e:#}. `tunmon gui` still works.")),
        }
    } else {
        note("No systemd user session here, so no background monitoring. Run `tunmon daemon` yourself, or use `tunmon gui`.");
    }

    let desktop = gui::desktop_session();
    if desktop {
        gui::install_launcher_for(&exe)?;
        ok("Added tunmon to your application menu");
    }

    let store = crate::store::Store::open_default().ok();
    let found = discovery::discover(&cfg, store.as_ref()).await;
    let tunnels: Vec<&str> = found.connectors.iter().map(|c| c.provider.as_str()).collect();
    if found.routes.is_empty() {
        note("No tunnels found yet. Start cloudflared or ngrok and tunmon will pick them up by itself.");
    } else {
        ok(&format!(
            "Found {} {} serving {} {}",
            tunnels.len(),
            if tunnels.len() == 1 { "tunnel" } else { "tunnels" },
            found.routes.len(),
            if found.routes.len() == 1 { "site" } else { "sites" }
        ));
    }

    println!();
    if !on_path(&bin_dir()) {
        println!("Note: {} is not on your PATH yet. Open a new terminal, or run it as {}.", bin_dir().display(), exe.display());
    }
    println!("Dashboard:  http://{}/", cfg.listen);
    println!("Check now:  tunmon doctor");
    println!("Remove:     tunmon uninstall");

    if opts.open && desktop {
        if background {
            // Give the service a moment to bind its port before opening.
            for _ in 0..30 {
                if crate::daemon_alive(&cfg).await {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            let _ = gui::open(&format!("http://{}/", cfg.listen));
        } else {
            println!("\nOpening tunmon. Monitoring runs while the window is open.");
            crate::run_gui(std::sync::Arc::new(cfg), cfg_file).await?;
        }
    }
    Ok(())
}

pub fn uninstall(purge: bool) -> Result<()> {
    let mut removed = Vec::new();
    if service::unit_path().exists() {
        let _ = service::uninstall_quiet();
        removed.push("background service");
    }
    for p in [gui::launcher_path(), gui::icon_path()] {
        if p.exists() {
            std::fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
            if !removed.contains(&"menu entry") {
                removed.push("menu entry");
            }
        }
    }
    let bin = installed_path();
    if bin.exists() {
        // Removing a running executable is fine on Linux.
        std::fs::remove_file(&bin).with_context(|| format!("removing {}", bin.display()))?;
        removed.push("program");
    }
    if purge {
        for dir in [util::config_dir(), util::data_dir()] {
            if dir.exists() {
                std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
            }
        }
        removed.push("settings and history");
    }
    if removed.is_empty() {
        println!("tunmon is not installed for this user.");
    } else {
        println!("Removed: {}.", removed.join(", "));
        if !purge {
            println!(
                "Your settings and history are still in {} and {}. `tunmon uninstall --purge` removes them too.",
                util::config_dir().display(),
                util::data_dir().display()
            );
        }
    }
    Ok(())
}

fn is_root() -> bool {
    // The owner of /proc/self is the effective user.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").map(|m| m.uid() == 0).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}
