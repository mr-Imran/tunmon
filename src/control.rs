//! Starting, stopping and restarting tunnel clients.
//!
//! Tunnels run by systemd are controlled through systemctl. A tunnel
//! started by hand can be stopped, but not started again: its command line
//! usually holds the tunnel token, which tunmon deliberately never stores.

use crate::model::Connector;
use anyhow::{bail, Result};
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Start,
    Stop,
    Restart,
}

impl Action {
    pub fn verb(self) -> &'static str {
        match self {
            Action::Start => "start",
            Action::Stop => "stop",
            Action::Restart => "restart",
        }
    }
}

/// What the dashboard may offer for a connector.
#[derive(serde::Serialize, Clone, Debug, Default, PartialEq)]
pub struct Abilities {
    pub start: bool,
    pub stop: bool,
    pub restart: bool,
    /// Shown when an action is not possible, or needs more than a click.
    pub note: Option<String>,
}

fn valid_unit(unit: &str) -> bool {
    unit.ends_with(".service")
        && unit.len() < 200
        && unit.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':' | '\\'))
}

fn owned_by_me(pid: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let me = std::fs::metadata("/proc/self").map(|m| m.uid()).ok();
        let them = std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).ok();
        me.is_some() && me == them
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

pub fn abilities(c: &Connector) -> Abilities {
    match (&c.unit, c.unit_user) {
        (Some(unit), true) if valid_unit(unit) => {
            Abilities { start: !c.running, stop: c.running, restart: c.running, note: None }
        }
        (Some(unit), false) if valid_unit(unit) => Abilities {
            start: !c.running,
            stop: c.running,
            restart: c.running,
            note: Some(format!("{unit} is a system service, so your password may be asked for.")),
        },
        _ => match c.pid {
            Some(pid) if c.running && owned_by_me(pid) => Abilities {
                stop: true,
                note: Some("Started by hand, not by a service: it can be stopped here, but has to be started again the way you started it.".into()),
                ..Default::default()
            },
            _ if c.running => Abilities { note: Some("Run by another user, so it cannot be controlled from here.".into()), ..Default::default() },
            _ => Abilities { note: Some("Not run by a service, so tunmon does not know how to start it.".into()), ..Default::default() },
        },
    }
}

fn run(cmd: &mut Command) -> Result<()> {
    let out = cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    bail!("{}", if err.is_empty() { format!("exited with {}", out.status) } else { err })
}

pub fn perform(c: &Connector, action: Action) -> Result<String> {
    let can = abilities(c);
    let allowed = match action {
        Action::Start => can.start,
        Action::Stop => can.stop,
        Action::Restart => can.restart,
    };
    if !allowed {
        bail!("{}", can.note.unwrap_or_else(|| format!("cannot {} this tunnel right now", action.verb())));
    }
    if let Some(unit) = c.unit.as_ref().filter(|u| valid_unit(u)) {
        let mut cmd = Command::new("systemctl");
        if c.unit_user {
            cmd.arg("--user");
        }
        cmd.args([action.verb(), "--", unit]);
        return match run(&mut cmd) {
            Ok(()) => Ok(format!(
                "{} {unit}",
                match action {
                    Action::Start => "Started",
                    Action::Stop => "Stopped",
                    Action::Restart => "Restarted",
                }
            )),
            Err(e) if !c.unit_user => {
                bail!("{e}. Run it yourself: sudo systemctl {} {unit}", action.verb())
            }
            Err(e) => Err(e),
        };
    }
    let pid = c.pid.ok_or_else(|| anyhow::anyhow!("no process to stop"))?;
    run(Command::new("kill").args(["-TERM", &pid.to_string()]))?;
    Ok(format!("Stopped process {pid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(unit: Option<&str>, user: bool, running: bool, pid: Option<u32>) -> Connector {
        Connector {
            provider: "cloudflared".into(),
            key: "t".into(),
            unit: unit.map(str::to_string),
            unit_user: user,
            running,
            pid,
            ..Default::default()
        }
    }

    #[test]
    fn user_services_are_fully_controllable() {
        let a = abilities(&conn(Some("cloudflared-app.service"), true, true, Some(1)));
        assert_eq!((a.start, a.stop, a.restart, a.note), (false, true, true, None));
        let a = abilities(&conn(Some("cloudflared-app.service"), true, false, None));
        assert_eq!((a.start, a.stop, a.restart), (true, false, false));
    }

    #[test]
    fn system_services_warn_about_passwords() {
        let a = abilities(&conn(Some("cloudflared.service"), false, true, Some(1)));
        assert!(a.stop && a.note.unwrap().contains("password"));
    }

    #[test]
    fn hand_started_processes_can_only_be_stopped() {
        let a = abilities(&conn(None, false, true, Some(std::process::id())));
        assert_eq!((a.start, a.stop, a.restart), (false, true, false));
        let a = abilities(&conn(None, false, false, None));
        assert!(!a.start && !a.stop && a.note.is_some());
        assert!(perform(&conn(None, false, false, None), Action::Start).is_err());
    }

    #[test]
    fn unit_names_are_checked() {
        assert!(valid_unit("cloudflared@prod.service"));
        assert!(!valid_unit("foo.service; rm -rf /"));
        assert!(!valid_unit("--force"));
        assert!(!abilities(&conn(Some("x.service --now"), true, true, Some(1))).stop);
    }
}
