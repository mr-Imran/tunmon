//! The desktop window: the dashboard shown in a browser "app" window, with
//! no tabs or address bar, plus a launcher for the application menu.

use crate::util;
use anyhow::{Context, Result};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

/// Browsers that can show a page as a standalone window.
const APP_BROWSERS: &[&str] =
    &["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge", "vivaldi"];

pub const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
<rect width="64" height="64" rx="14" fill="#181b1e"/>
<path d="M12 46V34a20 20 0 0 1 40 0v12" fill="none" stroke="#40c98a" stroke-width="6" stroke-linecap="round"/>
<path d="M24 46V35a8 8 0 0 1 16 0v11" fill="none" stroke="#e9e9e6" stroke-width="5" stroke-linecap="round"/>
</svg>
"##;

fn in_path(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(name)).find(|p| p.is_file())
}

/// Opens the dashboard. Returns the window's process when it has one of its
/// own, so the caller can wait for the window to close.
pub fn open(url: &str) -> Result<Option<Child>> {
    if let Some(browser) = APP_BROWSERS.iter().find_map(|b| in_path(b)) {
        // A dedicated profile keeps this window out of the user's normal
        // browser session, and makes the process live as long as the window.
        let profile = profile_dir();
        std::fs::create_dir_all(&profile).with_context(|| format!("creating {}", profile.display()))?;
        let child = Command::new(&browser)
            .arg(format!("--app={url}"))
            .arg(format!("--user-data-dir={}", profile.display()))
            .args(["--class=tunmon", "--no-first-run", "--no-default-browser-check", "--window-size=1180,900"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("starting {}", browser.display()))?;
        return Ok(Some(child));
    }
    // No Chromium-family browser: a normal tab in the default browser.
    Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("no browser found: install Chrome or Chromium, or open the dashboard URL yourself")?;
    Ok(None)
}

fn profile_dir() -> PathBuf {
    util::data_dir().join("gui-profile")
}

/// The pid in Chrome's `SingletonLock`, a symlink to `<hostname>-<pid>`.
fn lock_pid(target: &str) -> Option<u32> {
    target.rsplit_once('-')?.1.parse().ok()
}

/// The browser process that owns the tunmon profile, if one is running.
fn profile_owner() -> Option<u32> {
    let target = std::fs::read_link(profile_dir().join("SingletonLock")).ok()?;
    let pid = lock_pid(&target.to_string_lossy())?;
    // A stale lock can name a pid that now belongs to something else.
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    // Chrome rewrites its arguments into one space-separated string.
    let marker = format!("--user-data-dir={}", profile_dir().display());
    String::from_utf8_lossy(&cmdline).replace('\0', " ").contains(&marker).then_some(pid)
}

/// Blocks until the dashboard window is closed. When a tunmon window is
/// already open, Chrome passes the new one to that instance and the process
/// we started exits at once; the window then lives in the existing one.
pub fn wait_closed(mut window: Child) {
    let _ = window.wait();
    while let Some(pid) = profile_owner() {
        if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

pub fn desktop_entry(exe: &str) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=tunmon\nComment=Tunnel monitor\nExec=\"{exe}\" gui\nIcon=tunmon\n\
         Terminal=false\nCategories=Network;Monitor;\nStartupWMClass=tunmon\n"
    )
}

/// Adds tunmon to the desktop's application menu.
pub fn install_launcher() -> Result<()> {
    let exe = std::env::current_exe().context("locating the tunmon binary")?;
    let entry = install_launcher_for(&exe)?;
    println!("Added tunmon to the application menu ({})", entry.display());
    Ok(())
}

pub fn launcher_path() -> PathBuf {
    util::xdg_data_home().join("applications/tunmon.desktop")
}

pub fn icon_path() -> PathBuf {
    util::xdg_data_home().join("icons/hicolor/scalable/apps/tunmon.svg")
}

/// Whether a graphical desktop session is running.
pub fn desktop_session() -> bool {
    ["WAYLAND_DISPLAY", "DISPLAY", "XDG_CURRENT_DESKTOP"].iter().any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()))
}

pub fn install_launcher_for(exe: &std::path::Path) -> Result<PathBuf> {
    let data = util::xdg_data_home();
    let icon_dir = data.join("icons/hicolor/scalable/apps");
    let app_dir = data.join("applications");
    std::fs::create_dir_all(&icon_dir)?;
    std::fs::create_dir_all(&app_dir)?;
    std::fs::write(icon_dir.join("tunmon.svg"), ICON_SVG)?;
    let entry = app_dir.join("tunmon.desktop");
    std::fs::write(&entry, desktop_entry(&exe.to_string_lossy())).with_context(|| format!("writing {}", entry.display()))?;
    let _ = Command::new("update-desktop-database").arg(&app_dir).stdout(Stdio::null()).stderr(Stdio::null()).status();
    Ok(entry)
}

#[cfg(test)]
mod tests {
    #[test]
    fn singleton_lock_target() {
        assert_eq!(super::lock_pid("my-laptop-391751"), Some(391751));
        assert_eq!(super::lock_pid("host"), None);
    }

    #[test]
    fn launcher_runs_the_gui_command() {
        let text = super::desktop_entry("/home/me/My Apps/tunmon");
        assert!(text.contains("Exec=\"/home/me/My Apps/tunmon\" gui\n"));
        assert!(text.contains("StartupWMClass=tunmon"));
    }
}
