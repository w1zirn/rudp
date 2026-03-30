use std::io;
use std::mem::{self, size_of};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::packet::{ParsedIpv4TcpPacket, parse_ipv4_tcp};

pub struct RawSocket {
    fd: OwnedFd,
}

impl RawSocket {
    pub fn tcp_sender() -> Result<Self> {
        let fd = create_raw_socket(libc::IPPROTO_TCP)
            .context("failed to create raw TCP sender socket; run as root or grant CAP_NET_RAW")?;
        let socket = Self { fd };
        socket
            .set_ip_hdrincl()
            .context("failed to enable IP_HDRINCL on raw sender socket")?;
        Ok(socket)
    }

    pub fn tcp_receiver(read_timeout: Duration) -> Result<Self> {
        let fd = create_raw_socket(libc::IPPROTO_TCP).context(
            "failed to create raw TCP receiver socket; run as root or grant CAP_NET_RAW",
        )?;
        let socket = Self { fd };
        socket
            .set_recv_timeout(read_timeout)
            .context("failed to configure raw receiver timeout")?;
        Ok(socket)
    }

    pub fn send_to(&self, packet: &[u8], dst: SocketAddrV4) -> Result<()> {
        let addr = sockaddr_from_v4(dst);
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&addr as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };

        if sent < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("failed to send raw packet to {}", dst));
        }

        if sent as usize != packet.len() {
            bail!(
                "short write on raw socket: expected {}, sent {}",
                packet.len(),
                sent
            );
        }

        Ok(())
    }

    pub fn recv(&self, buffer: &mut [u8]) -> Result<Option<usize>> {
        let received = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
            )
        };

        if received < 0 {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                return Ok(None);
            }
            return Err(err).context("failed to receive from raw socket");
        }

        Ok(Some(received as usize))
    }

    pub fn recv_tcp<'a>(&self, buffer: &'a mut [u8]) -> Result<Option<ParsedIpv4TcpPacket<'a>>> {
        match self.recv(buffer)? {
            Some(size) => Ok(parse_ipv4_tcp(&buffer[..size])),
            None => Ok(None),
        }
    }

    pub fn recv_tcp_filtered<'a, F>(
        &self,
        buffer: &'a mut [u8],
        mut filter: F,
    ) -> Result<Option<ParsedIpv4TcpPacket<'a>>>
    where
        F: FnMut(&ParsedIpv4TcpPacket) -> bool,
    {
        if let Some(packet) = self.recv_tcp(buffer)? {
            if filter(&packet) {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }

    fn set_ip_hdrincl(&self) -> Result<()> {
        let enabled: libc::c_int = 1;
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                (&enabled as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };

        if rc < 0 {
            return Err(io::Error::last_os_error()).context("setsockopt(IP_HDRINCL) failed");
        }

        Ok(())
    }

    fn set_recv_timeout(&self, timeout: Duration) -> Result<()> {
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as _,
            tv_usec: timeout.subsec_micros() as _,
        };
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };

        if rc < 0 {
            return Err(io::Error::last_os_error()).context("setsockopt(SO_RCVTIMEO) failed");
        }

        Ok(())
    }
}

fn create_raw_socket(protocol: libc::c_int) -> Result<OwnedFd> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_INET, SOCK_RAW) failed");
    }

    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    Ok(owned)
}

#[cfg(target_os = "linux")]
fn sockaddr_from_v4(addr: SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_be_bytes(addr.ip().octets()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn sockaddr_from_v4(addr: SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_be_bytes(addr.ip().octets()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

pub fn format_socket(ip: Ipv4Addr, port: u16) -> String {
    format!("{}:{}", ip, port)
}
