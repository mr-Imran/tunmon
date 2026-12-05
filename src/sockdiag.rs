//! Byte counters of open TCP connections, straight from the kernel through
//! the inet_diag netlink interface (what `ss -ti` uses). Any user may read
//! them, and one request returns every connection. The kernel walks its
//! whole connection table to answer (about 3 ms on a desktop), so callers
//! should not ask more than every few seconds.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sock {
    /// The kernel's unique id for this connection.
    pub cookie: u64,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// Bytes this side sent that the other side acknowledged.
    pub sent: u64,
    pub received: u64,
}

const NETLINK_INET_DIAG: libc::c_int = 4;
const TCPDIAG_GETSOCK: u16 = 18;
const INET_DIAG_INFO: u16 = 2;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const HDR: usize = 16;
const DIAG_MSG: usize = 72;
/// `tcpi_bytes_acked` and `tcpi_bytes_received` in `struct tcp_info`.
const ACKED_AT: usize = 120;
const RECEIVED_AT: usize = 128;

/// Connection states that still carry data: everything but LISTEN,
/// SYN_SENT/SYN_RECV, TIME_WAIT and CLOSE.
const STATES: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 8) | (1 << 9) | (1 << 11);

struct Fd(libc::c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// The older TCPDIAG_GETSOCK request. Unlike the per-family one it returns
/// IPv4 and IPv6 in a single pass over the kernel's connection table,
/// which is most of the cost: the table has a bucket per possible
/// connection, empty or not.
fn request(seq: u32) -> [u8; HDR + 60] {
    let mut b = [0u8; HDR + 60];
    b[0..4].copy_from_slice(&((HDR + 60) as u32).to_ne_bytes());
    b[4..6].copy_from_slice(&TCPDIAG_GETSOCK.to_ne_bytes());
    // NLM_F_REQUEST | NLM_F_DUMP
    b[6..8].copy_from_slice(&(0x1u16 | 0x300).to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    // struct inet_diag_req: family, src_len, dst_len, ext, id (48), states, dbs
    b[HDR] = libc::AF_INET as u8;
    b[HDR + 3] = 1 << (INET_DIAG_INFO - 1);
    b[HDR + 52..HDR + 56].copy_from_slice(&STATES.to_ne_bytes());
    b
}

fn addr(family: u8, bytes: &[u8], port_be: &[u8]) -> SocketAddr {
    let port = u16::from_be_bytes([port_be[0], port_be[1]]);
    let ip = if family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        let mut a = [0u8; 16];
        a.copy_from_slice(&bytes[..16]);
        let v6 = Ipv6Addr::from(a);
        v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6))
    };
    SocketAddr::new(ip, port)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_ne_bytes(x)
}

/// Parses one buffer of replies. Returns `true` once the dump is complete.
fn parse(buf: &[u8], out: &mut Vec<Sock>) -> io::Result<bool> {
    let mut off = 0;
    while off + HDR <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap_or_default()) as usize;
        let kind = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if len < HDR || off + len > buf.len() {
            break;
        }
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let code = i32::from_ne_bytes(buf[off + HDR..off + HDR + 4].try_into().unwrap_or_default());
                return Err(io::Error::from_raw_os_error(-code));
            }
            _ if len >= HDR + DIAG_MSG => {
                let m = &buf[off + HDR..off + len];
                let family = m[0];
                let id = &m[4..52];
                let local = addr(family, &id[4..20], &id[0..2]);
                let remote = addr(family, &id[20..36], &id[2..4]);
                let cookie = u32::from_ne_bytes(id[40..44].try_into().unwrap_or_default()) as u64
                    | (u32::from_ne_bytes(id[44..48].try_into().unwrap_or_default()) as u64) << 32;
                // Attributes follow, each 4-byte aligned.
                let mut a = DIAG_MSG;
                while a + 4 <= m.len() {
                    let alen = u16::from_ne_bytes([m[a], m[a + 1]]) as usize;
                    let atype = u16::from_ne_bytes([m[a + 2], m[a + 3]]);
                    if alen < 4 || a + alen > m.len() {
                        break;
                    }
                    let data = &m[a + 4..a + alen];
                    if atype == INET_DIAG_INFO && data.len() >= RECEIVED_AT + 8 {
                        out.push(Sock {
                            cookie,
                            local,
                            remote,
                            sent: u64_at(data, ACKED_AT),
                            received: u64_at(data, RECEIVED_AT),
                        });
                    }
                    a += (alen + 3) & !3;
                }
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(false)
}

/// Every open TCP connection on this machine, IPv4 and IPv6.
pub fn tcp_sockets() -> io::Result<Vec<Sock>> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, NETLINK_INET_DIAG) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = Fd(fd);
    // A stalled kernel reply must never hang the sampler.
    let tv = libc::timeval { tv_sec: 1, tv_usec: 0 };
    unsafe {
        libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    let mut out = Vec::new();
    let mut buf = vec![0u8; 32 * 1024];
    {
        let req = request(1);
        let sent = unsafe { libc::send(fd.0, req.as_ptr() as *const libc::c_void, req.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        loop {
            let n = unsafe { libc::recv(fd.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 || parse(&buf[..n as usize], &mut out)? {
                break;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(
        family: u8,
        local: [u8; 4],
        lport: u16,
        remote: [u8; 4],
        rport: u16,
        cookie: u64,
        acked: u64,
        recv: u64,
    ) -> Vec<u8> {
        let mut info = vec![0u8; 232];
        info[ACKED_AT..ACKED_AT + 8].copy_from_slice(&acked.to_ne_bytes());
        info[RECEIVED_AT..RECEIVED_AT + 8].copy_from_slice(&recv.to_ne_bytes());
        let mut m = vec![0u8; DIAG_MSG];
        m[0] = family;
        m[4..6].copy_from_slice(&lport.to_be_bytes());
        m[6..8].copy_from_slice(&rport.to_be_bytes());
        m[8..12].copy_from_slice(&local);
        m[24..28].copy_from_slice(&remote);
        m[44..48].copy_from_slice(&(cookie as u32).to_ne_bytes());
        m[48..52].copy_from_slice(&((cookie >> 32) as u32).to_ne_bytes());
        m.extend_from_slice(&((info.len() + 4) as u16).to_ne_bytes());
        m.extend_from_slice(&INET_DIAG_INFO.to_ne_bytes());
        m.extend_from_slice(&info);
        let mut msg = Vec::new();
        msg.extend_from_slice(&((HDR + m.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&TCPDIAG_GETSOCK.to_ne_bytes());
        msg.extend_from_slice(&[0u8; 10]);
        msg.extend_from_slice(&m);
        msg
    }

    #[test]
    fn parses_replies() {
        let mut buf = message(libc::AF_INET as u8, [127, 0, 0, 1], 3000, [127, 0, 0, 1], 41000, 0x1_0000_0002, 500, 9000);
        let mut done = vec![0u8; HDR + 4];
        done[0..4].copy_from_slice(&((HDR + 4) as u32).to_ne_bytes());
        done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        buf.extend_from_slice(&done);
        let mut out = Vec::new();
        assert!(parse(&buf, &mut out).unwrap());
        assert_eq!(
            out,
            vec![Sock {
                cookie: 0x1_0000_0002,
                local: "127.0.0.1:3000".parse().unwrap(),
                remote: "127.0.0.1:41000".parse().unwrap(),
                sent: 500,
                received: 9000
            }]
        );
    }

    #[test]
    fn reads_this_machine() {
        // A connection of our own must show up with its bytes.
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.write_all(&[7u8; 5000]).unwrap();
        let mut got = vec![0u8; 5000];
        server.read_exact(&mut got).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let socks = tcp_sockets().unwrap();
        let s = socks.iter().find(|s| s.local.port() == port).expect("server side listed");
        assert_eq!(s.received, 5000);

        // IPv6 comes back from the same single request.
        let Ok(l6) = std::net::TcpListener::bind("[::1]:0") else { return };
        let port6 = l6.local_addr().unwrap().port();
        let mut c6 = std::net::TcpStream::connect(("::1", port6)).unwrap();
        let (mut s6, _) = l6.accept().unwrap();
        c6.write_all(&[1u8; 700]).unwrap();
        let mut got = vec![0u8; 700];
        s6.read_exact(&mut got).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let socks = tcp_sockets().unwrap();
        let s = socks.iter().find(|s| s.local.port() == port6).expect("IPv6 server side listed");
        assert_eq!((s.local.ip(), s.received), ("::1".parse::<IpAddr>().unwrap(), 700));
    }
}
