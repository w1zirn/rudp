use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

pub fn infer_source_ip(remote_ip: Ipv4Addr, remote_port: u16) -> Result<Ipv4Addr> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .context("failed to bind UDP socket for source IP inference")?;
    probe
        .connect((remote_ip, remote_port))
        .with_context(|| format!("failed to probe route to {}:{}", remote_ip, remote_port))?;

    match probe
        .local_addr()
        .context("failed to read inferred local address")?
    {
        SocketAddr::V4(addr) => Ok(*addr.ip()),
        SocketAddr::V6(_) => {
            bail!("route probe returned an IPv6 address, but this demo is IPv4 only")
        }
    }
}

pub fn generate_isn(src: SocketAddrV4, dst: SocketAddrV4) -> u32 {
    let mut seed = now_nanos() ^ ((std::process::id() as u64) << 16);
    seed ^= u32::from_be_bytes(src.ip().octets()) as u64;
    seed ^= (src.port() as u64) << 32;
    seed ^= u32::from_be_bytes(dst.ip().octets()) as u64;
    seed ^= dst.port() as u64;
    mix64(seed) as u32
}

pub fn next_ip_identification(seed: u32, salt: u32) -> u16 {
    let mixed = mix64(((seed as u64) << 32) ^ salt as u64 ^ now_nanos());
    mixed as u16
}

pub fn pseudo_random_percent(percent: u8, salt: u64) -> bool {
    match percent {
        0 => false,
        100..=u8::MAX => true,
        _ => {
            let seed = now_nanos() ^ ((std::process::id() as u64) << 32) ^ salt;
            mix64(seed) % 100 < percent as u64
        }
    }
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn mix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ceb9fe1a85ec53);
    x ^= x >> 33;
    x
}

#[cfg(test)]
mod tests {
    use super::pseudo_random_percent;

    #[test]
    fn pseudo_random_percent_handles_edges() {
        assert!(!pseudo_random_percent(0, 1));
        assert!(pseudo_random_percent(100, 1));
    }
}
