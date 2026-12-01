//! Runs the daemon as a systemd user service.

use crate::util;
use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

const UNIT: &str = "tunmon.service";

pub fn unit_path() -> PathBuf {
    util::systemd_user_dir().join(UNIT)
}

pub fn unit_text(exe: &str) -> String {
    format!(
        "[Unit]\nDescription=tunmon - tunnel monitor\nAfter=network-online.target\nWants=network-online.target\n\n\
         [Service]\nExecStart=\"{exe}\" daemon\nRestart=on-failure\nRestartSec=5\n\n\
         [Install]\nWantedBy=default.target\n"
    )
}

fn systemctl(args: &[&str]) -> Result<()> {
    let status = Command::new("systemctl").arg("--user").args(args).status().context("running systemctl")?;
    if !status.success() {
        bail!("systemctl --user {} failed", args.join(" "));
    }
    Ok(())
}

/// Whether this session has a systemd user manager to talk to.
pub fn available() -> bool {
    Command::new("systemctl")
        .args(["--user", "show-environment"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Writes the unit for `exe`, then enables and (re)starts it, so running
/// this again after an upgrade picks up the new binary.
pub fn install_for(exe: &std::path::Path) -> Result<()> {
    let exe = exe.to_string_lossy();
    let path = unit_path();
    std::fs::create_dir_all(util::systemd_user_dir())?;
    std::fs::write(&path, unit_text(&exe)).with_context(|| format!("writing {}", path.display()))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", UNIT])?;
    systemctl(&["restart", UNIT])?;
    Ok(())
}

pub fn install() -> Result<()> {
    let exe = std::env::current_exe().context("locating the tunmon binary")?;
    if exe.to_string_lossy().contains("/target/") {
        eprintln!("note: the service will run {}, a build directory. Run `tunmon setup` for a stable location.", exe.display());
    }
    install_for(&exe)?;
    println!("Installed and started {UNIT} ({})", unit_path().display());
    Ok(())
}

/// Lets the user service keep running after logout and start at boot.
/// Allowed for your own account on most distributions; harmless if not.
pub fn enable_linger() -> bool {
    let user = std::env::var("USER").unwrap_or_default();
    if user.is_empty() {
        return false;
    }
    Command::new("loginctl")
        .args(["enable-linger", &user])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn uninstall() -> Result<()> {
    let path = unit_path();
    if !path.exists() {
        bail!("{} is not installed", path.display());
    }
    let _ = systemctl(&["disable", "--now", UNIT]);
    std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    systemctl(&["daemon-reload"])?;
    println!("Removed {UNIT}");
    Ok(())
}

/// Stops and removes the unit without complaining if parts are missing.
pub fn uninstall_quiet() -> Result<()> {
    let _ = systemctl(&["disable", "--now", UNIT]);
    let path = unit_path();
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    let _ = systemctl(&["daemon-reload"]);
    Ok(())
}

pub fn status() -> Result<()> {
    let _ = Command::new("systemctl").args(["--user", "--no-pager", "status", UNIT]).status()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_quotes_the_binary_path() {
        let text = super::unit_text("/home/me/My Apps/tunmon");
        assert!(text.contains("ExecStart=\"/home/me/My Apps/tunmon\" daemon\n"));
        assert!(text.contains("WantedBy=default.target"));
    }
}
