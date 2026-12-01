//! Update checks against the project's GitHub releases, and in-place
//! updates: download, verify the checksum, swap the binary, restart.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

const USER_AGENT: &str = concat!("tunmon/", env!("CARGO_PKG_VERSION"), " (update check)");
pub const CURRENT: &str = env!("CARGO_PKG_VERSION");

/// `owner/name` from the repository URL in Cargo.toml.
pub fn repo() -> &'static str {
    env!("CARGO_PKG_REPOSITORY").trim_start_matches("https://github.com/").trim_end_matches('/')
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UpdateInfo {
    pub current: String,
    pub latest: Option<String>,
    pub available: bool,
    pub url: Option<String>,
    /// Release notes, as written on GitHub.
    pub notes: Option<String>,
    pub checked_at: u64,
    pub error: Option<String>,
    /// Whether this copy can replace itself (an installed release, not a
    /// build from source or a read-only location).
    pub can_apply: bool,
    pub cannot_apply_reason: Option<String>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// `v1.2.3` or `1.2.3-rc1` to comparable numbers; pre-release suffixes are
/// ignored for ordering.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches('v');
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    Some((parts.next()??, parts.next().flatten().unwrap_or(0), parts.next().flatten().unwrap_or(0)))
}

pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder().user_agent(USER_AGENT).timeout(Duration::from_secs(60)).build()?)
}

/// The binary this process should replace when updating.
pub fn target_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate the running program: {e}"))?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let shown = exe.to_string_lossy();
    if shown.contains("/target/debug/") || shown.contains("/target/release/") || shown.contains("/.cargo/bin/") {
        return Err("this copy was built from source; update it with git pull and cargo".into());
    }
    let dir = exe.parent().ok_or("the program has no folder")?;
    // A test write tells us whether we may replace files there.
    let probe = dir.join(".tunmon-write-test");
    match std::fs::write(&probe, b"") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            Ok(exe)
        }
        Err(_) => Err(format!("{} is not writable by this user; reinstall with the install script", dir.display())),
    }
}

pub async fn check() -> UpdateInfo {
    let mut info = UpdateInfo { current: CURRENT.to_string(), checked_at: crate::util::now(), ..Default::default() };
    match target_path() {
        Ok(_) => info.can_apply = true,
        Err(why) => info.cannot_apply_reason = Some(why),
    }
    let url = format!("https://api.github.com/repos/{}/releases/latest", repo());
    let result = async {
        let resp = client()?.get(&url).header("accept", "application/vnd.github+json").send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            bail!("no releases published yet");
        }
        Ok::<Release, anyhow::Error>(resp.error_for_status()?.json::<Release>().await?)
    }
    .await;
    match result {
        Ok(r) if !r.draft && !r.prerelease => {
            info.available = is_newer(&r.tag_name, CURRENT);
            info.latest = Some(r.tag_name.trim_start_matches('v').to_string());
            info.url = Some(r.html_url);
            info.notes = r.body.map(|b| b.chars().take(4000).collect());
        }
        Ok(_) => {}
        Err(e) => info.error = Some(format!("{e:#}")),
    }
    info
}

fn arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        other => bail!("no release builds for {other}"),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// The `tunmon` file inside a release archive.
fn extract_binary(archive: &[u8]) -> Result<Vec<u8>> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    for entry in tar.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        if path.file_name().is_some_and(|n| n == "tunmon") && entry.header().entry_type().is_file() {
            let mut out = Vec::with_capacity(entry.size() as usize);
            entry.read_to_end(&mut out)?;
            return Ok(out);
        }
    }
    bail!("the release archive does not contain tunmon")
}

/// Downloads `version` (e.g. `0.2.0`), checks it and installs it over the
/// running binary. Returns the installed path.
pub async fn apply(version: &str) -> Result<PathBuf> {
    let target = target_path().map_err(anyhow::Error::msg)?;
    let asset = format!("tunmon-{}-linux.tar.gz", arch()?);
    let base = format!("https://github.com/{}/releases/download/v{}", repo(), version.trim_start_matches('v'));
    let http = client()?;

    let archive =
        http.get(format!("{base}/{asset}")).send().await?.error_for_status().context("downloading the update")?.bytes().await?;
    let sums = http
        .get(format!("{base}/{asset}.sha256"))
        .send()
        .await?
        .error_for_status()
        .context("downloading the checksum")?
        .text()
        .await?;
    let want = sums.split_whitespace().next().unwrap_or_default().to_lowercase();
    if want.len() != 64 || sha256_hex(&archive) != want {
        bail!("the download did not match its checksum; nothing was changed");
    }

    let binary = extract_binary(&archive)?;
    install_binary(&target, &binary)?;
    Ok(target)
}

/// Writes next to the target and renames over it: the running process keeps
/// its old copy until it restarts, and a failure leaves the old one in place.
fn install_binary(target: &Path, binary: &[u8]) -> Result<()> {
    if binary.len() < 1024 || &binary[..4] != b"\x7fELF" {
        bail!("the downloaded file is not a Linux program; nothing was changed");
    }
    let tmp = target.with_file_name(".tunmon.update");
    std::fs::write(&tmp, binary).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, target).with_context(|| format!("replacing {}", target.display()))?;
    Ok(())
}

/// Replaces this process with the program at `path`, same arguments and
/// same process id, so a systemd service carries on without noticing.
pub fn restart_into(path: &Path) -> anyhow::Error {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let args: Vec<String> = std::env::args().skip(1).collect();
        anyhow::Error::new(std::process::Command::new(path).args(args).exec())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::anyhow!("restarting in place is not supported on this system")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("2.0.1-rc1"), Some((2, 0, 1)));
        assert_eq!(parse_version("garbage"), None);
        assert!(is_newer("v0.2.0", "0.1.0"));
        assert!(is_newer("0.1.10", "0.1.9"));
        assert!(!is_newer("v0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
        assert!(!is_newer("nonsense", "0.1.0"));
    }

    #[test]
    fn repo_comes_from_the_manifest() {
        assert_eq!(repo(), "mr-Imran/tunmon");
    }

    #[test]
    fn archive_extraction_and_checksums() {
        let mut tarball = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tarball, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            for (name, data) in [("./README.md", &b"readme"[..]), ("./tunmon", &b"\x7fELF-binary"[..])] {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o755);
                header.set_cksum();
                builder.append_data(&mut header, name, data).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
        }
        assert_eq!(extract_binary(&tarball).unwrap(), b"\x7fELF-binary");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn refuses_to_install_something_that_is_not_a_program() {
        let dir = std::env::temp_dir().join(format!("tunmon-update-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("tunmon");
        std::fs::write(&target, b"old").unwrap();
        assert!(install_binary(&target, b"<html>not found</html>").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"old", "the old copy is untouched");
        let mut good = b"\x7fELF".to_vec();
        good.resize(2048, 0);
        install_binary(&target, &good).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), good);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
