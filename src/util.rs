use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn human_dur(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86399 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86400),
    }
}

/// `1536000` -> `1.54 MB`. Decimal units, as network tools report them.
pub fn human_bytes(n: f64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let mut v = n.max(0.0);
    let mut i = 0;
    while v >= 1000.0 && i < UNITS.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{v:.0} B")
    } else if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else if v >= 10.0 {
        format!("{v:.1} {}", UNITS[i])
    } else {
        format!("{v:.2} {}", UNITS[i])
    }
}

/// `6702` -> `6,702`.
pub fn human_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The one HTTP client used for everything on localhost: connector status
/// endpoints, the ngrok agent, the daemon's own API. Building a client is
/// expensive (it loads the certificate store), so it is done once.
pub fn local_client() -> &'static reqwest::Client {
    static CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder().timeout(std::time::Duration::from_secs(2)).no_proxy().build().unwrap_or_default()
    })
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

fn xdg(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| home().join(fallback))
}

pub fn config_dir() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config").join("tunmon")
}

pub fn data_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("tunmon")
}

/// The shared XDG data directory, for launchers and icons.
pub fn xdg_data_home() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share")
}

pub fn systemd_user_dir() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config").join("systemd/user")
}

/// A running process, as discovery sees it.
#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub pid: u32,
    pub comm: String,
    pub args: Vec<String>,
    /// The systemd unit it runs under, and whether that is a user unit.
    pub unit: Option<String>,
    pub unit_user: bool,
}

impl Proc {
    /// Value of the first of `flags` given as `--flag value` or `--flag=value`.
    pub fn arg(&self, flags: &[&str]) -> Option<String> {
        flags.iter().find_map(|f| arg_value(&self.args, f))
    }

    /// A path from the command line, resolved against the process's working directory.
    pub fn path_arg(&self, flags: &[&str]) -> Option<PathBuf> {
        let p = PathBuf::from(self.arg(flags)?);
        if p.is_absolute() {
            Some(p)
        } else {
            Some(self.cwd().unwrap_or_default().join(p))
        }
    }

    pub fn cwd(&self) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{}/cwd", self.pid)).ok()
    }
}

pub fn arg_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    args.iter().enumerate().find_map(|(i, a)| {
        if a == flag {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix(&prefix).map(str::to_string)
        }
    })
}

/// `(unit, is_user_unit)` from a /proc/<pid>/cgroup line such as
/// `0::/user.slice/user-1000.slice/user@1000.service/app.slice/foo.service`.
pub fn unit_from_cgroup(text: &str) -> (Option<String>, bool) {
    let path = text.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("");
    let unit = path.rsplit('/').next().filter(|s| s.ends_with(".service") && !s.starts_with("user@"));
    (unit.map(str::to_string), path.contains("/user@"))
}

/// Processes whose name (`comm`) is one of `names`, in pid order.
pub fn procs_named(names: &[&str]) -> Vec<Proc> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return out };
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let base = entry.path();
        let comm = std::fs::read_to_string(base.join("comm")).unwrap_or_default();
        let comm = comm.trim();
        if !names.contains(&comm) {
            continue;
        }
        let args: Vec<String> = std::fs::read(base.join("cmdline"))
            .map(|b| b.split(|c| *c == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect())
            .unwrap_or_default();
        let (unit, unit_user) = unit_from_cgroup(&std::fs::read_to_string(base.join("cgroup")).unwrap_or_default());
        out.push(Proc { pid, comm: comm.to_string(), args, unit, unit_user });
    }
    out.sort_by_key(|p| p.pid);
    out
}

// Published at https://www.cloudflare.com/ips/ ; these change very rarely.
const CF_V4: &[([u8; 4], u8)] = &[
    ([173, 245, 48, 0], 20),
    ([103, 21, 244, 0], 22),
    ([103, 22, 200, 0], 22),
    ([103, 31, 4, 0], 22),
    ([141, 101, 64, 0], 18),
    ([108, 162, 192, 0], 18),
    ([190, 93, 240, 0], 20),
    ([188, 114, 96, 0], 20),
    ([197, 234, 240, 0], 22),
    ([198, 41, 128, 0], 17),
    ([162, 158, 0, 0], 15),
    ([104, 16, 0, 0], 13),
    ([104, 24, 0, 0], 14),
    ([172, 64, 0, 0], 13),
    ([131, 0, 72, 0], 22),
];

const CF_V6: &[(u16, u16, u8)] = &[
    (0x2400, 0xcb00, 32),
    (0x2606, 0x4700, 32),
    (0x2803, 0xf800, 32),
    (0x2405, 0xb500, 32),
    (0x2405, 0x8100, 32),
    (0x2a06, 0x98c0, 29),
    (0x2c0f, 0xf248, 32),
];

fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len as u32)
    }
}

pub fn is_cloudflare_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let x = u32::from(v4);
            CF_V4.iter().any(|(net, len)| x & mask(*len) == u32::from(Ipv4Addr::from(*net)) & mask(*len))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let x = ((s[0] as u32) << 16) | s[1] as u32;
            CF_V6.iter().any(|(a, b, len)| x & mask(*len) == (((*a as u32) << 16) | *b as u32) & mask(*len))
        }
    }
}

#[derive(Clone, Debug)]
pub struct Listener {
    pub addr: IpAddr,
    pub port: u16,
    pub inode: u64,
}

fn parse_proc_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = s.rsplit_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // The kernel prints each 32-bit word in host byte order.
    let mut bytes = Vec::with_capacity(16);
    for chunk in ip_hex.as_bytes().chunks(8) {
        let word = u32::from_str_radix(std::str::from_utf8(chunk).ok()?, 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    let ip = match bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
        16 => {
            let arr: [u8; 16] = bytes.try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(arr))
        }
        _ => return None,
    };
    Some((ip, port))
}

fn parse_listeners(text: &str) -> Vec<Listener> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || f[3] != "0A" {
                return None;
            }
            let (addr, port) = parse_proc_addr(f[1])?;
            Some(Listener { addr, port, inode: f[9].parse().ok()? })
        })
        .collect()
}

/// TCP sockets in LISTEN state, from /proc/net/tcp{,6}.
pub fn listeners() -> Vec<Listener> {
    let mut out = Vec::new();
    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(file) {
            out.extend(parse_listeners(&text));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloudflare_ranges() {
        assert!(is_cloudflare_ip("104.16.132.229".parse().unwrap()));
        assert!(is_cloudflare_ip("172.64.80.1".parse().unwrap()));
        assert!(is_cloudflare_ip("2606:4700:3030::6815:4810".parse().unwrap()));
        assert!(!is_cloudflare_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_cloudflare_ip("192.168.1.10".parse().unwrap()));
        assert!(!is_cloudflare_ip("2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn proc_net_tcp() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
            0: 0100007F:4F11 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41234 1 0 100 0 0 10 0\n   \
            1: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 5 1 0 100 0 0 10 0\n";
        let l = parse_listeners(text);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].addr, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(l[0].port, 20241);
        assert_eq!(l[0].inode, 41234);
        let (ip, port) = parse_proc_addr("00000000000000000000000001000000:0BB8").unwrap();
        assert_eq!(ip, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(port, 3000);
    }

    #[test]
    fn sizes_and_counts() {
        assert_eq!(human_bytes(0.0), "0 B");
        assert_eq!(human_bytes(999.0), "999 B");
        assert_eq!(human_bytes(1536.0), "1.54 kB");
        assert_eq!(human_bytes(14_400_000.0), "14.4 MB");
        assert_eq!(human_bytes(121_000_000.0), "121 MB");
        assert_eq!(human_bytes(2.5e12), "2.50 TB");
        assert_eq!(human_count(0), "0");
        assert_eq!(human_count(999), "999");
        assert_eq!(human_count(6702), "6,702");
        assert_eq!(human_count(1_234_567), "1,234,567");
    }

    #[test]
    fn durations() {
        assert_eq!(human_dur(42), "42s");
        assert_eq!(human_dur(125), "2m");
        assert_eq!(human_dur(7300), "2h");
        assert_eq!(human_dur(200_000), "2d");
    }
}
