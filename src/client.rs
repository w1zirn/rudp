use crate::conn_info::{ConnInfo, ConnState};
use crate::config::Config;
use crate::network::{create_raw_socket, ParsedPacket, parse_tcp_packet, build_tcp_packet};
use crate::proto::{encode_packet, decode_packet};
use tokio::net::UdpSocket;
use std::net::{SocketAddr, Ipv4Addr};
use std::time::Duration;
use socket2::{Domain, Socket};
use std::io;
use log::{info, warn, debug};
use std::os::unix::io::AsRawFd;
use tokio::io::unix::AsyncFd;

pub async fn run(config: Config, xor_key: [u8; 16]) -> io::Result<()> {
    let local_udp = UdpSocket::bind(&config.listen_addr).await?;
    let remote_addr: SocketAddr = config.remote_addr.parse().unwrap();

    let raw_socket = create_raw_socket(Domain::IPV4)?;
    raw_socket.set_nonblocking(true)?;

    unsafe {
        libc::setsockopt(
            raw_socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_HDRINCL,
            &1i32 as *const _ as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        );
    }

    let async_raw_fd = AsyncFd::new(raw_socket)?;

    let mut conn_info = ConnInfo::new();
    let mut seq = 1u32;
    let mut ack = 1u32;
    let mut local_ip = Ipv4Addr::UNSPECIFIED;
    let mut local_port = 0u16;
    let mut _tcp_stream = None; // 持有 TCP 连接，避免 OS 发 RST

    loop {
        match conn_info.state {
            ConnState::Idle => {
                info!("Connecting via standard TCP to {}...", remote_addr);
                match tokio::net::TcpStream::connect(&remote_addr).await {
                    Ok(stream) => {
                        let local_addr = stream.local_addr()?;
                        local_port = local_addr.port();
                        if let SocketAddr::V4(v4) = local_addr {
                            local_ip = *v4.ip();
                        }
                        info!("TCP handshake complete, local_port={}, local_ip={}", local_port, local_ip);

                        // 尝试从 raw socket 中捕获 SYN-ACK，获取真实的 TCP seq/ack
                        // 内核在 connect() 返回前会将 SYN-ACK 拷贝一份到 raw socket 队列
                        let (real_seq, real_ack) =
                            capture_syn_ack_seq(&async_raw_fd, remote_addr, local_port).await;
                        seq = real_seq;
                        ack = real_ack;
                        info!("Initial seq={}, ack={}", seq, ack);

                        _tcp_stream = Some(stream);
                        conn_info.state = ConnState::Ready;
                    }
                    Err(e) => {
                        warn!("TCP connection failed: {}. Retrying in 1s...", e);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }

            ConnState::Ready => {
                let mut udp_buf = [0u8; 65535];
                tokio::select! {
                    // 本地 UDP 数据 → 发往服务端
                    res = local_udp.recv_from(&mut udp_buf) => {
                        if let Ok((len, src)) = res {
                            let conv_id = conn_info.conv_manager.get_or_create_conv(src);
                            let payload = encode_packet(
                                &mut conn_info,
                                &config.key,
                                conv_id,
                                &udp_buf[..len],
                                &xor_key,
                            );
                            let packet = build_tcp_packet(
                                SocketAddr::V4(std::net::SocketAddrV4::new(
                                    local_ip,
                                    local_port,
                                )),
                                remote_addr,
                                &payload,
                                seq,
                                ack,
                                0x18, // PSH | ACK
                            );
                            seq = seq.wrapping_add(payload.len() as u32);
                            send_raw(&async_raw_fd, &packet, remote_addr).await?;
                            debug!("Sent UDP data conv={} len={}", conv_id, len);
                        }
                    }

                    // raw socket 收到服务端回包
                    res = recv_raw(&async_raw_fd) => {
                        if let Ok((parsed, _)) = res {
                            if parsed.src_addr == remote_addr
                                && parsed.dst_addr.port() == local_port
                            {
                                if !parsed.payload.is_empty() {
                                    match decode_packet(
                                        &mut conn_info,
                                        &parsed.payload,
                                        &config.key,
                                        &xor_key,
                                    ) {
                                        Some((conv_id, data)) => {
                                            if let Some(addr) = conn_info
                                                .conv_manager
                                                .find_addr_by_conv(conv_id)
                                            {
                                                let _ = local_udp.send_to(&data, addr).await;
                                                debug!("Recv from server conv={} len={}", conv_id, data.len());
                                            }
                                        }
                                        None => {
                                            debug!("Received non-data or invalid packet, skipping");
                                        }
                                    }
                                }
                                // 更新 ack：ack = max(ack, peer_seq + payload_len)
                                if !parsed.payload.is_empty() {
                                    ack = ack.max(
                                        parsed.seq.wrapping_add(parsed.payload.len() as u32),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// 尝试从 raw socket 队列中捕获来自服务端的 SYN-ACK 包，
/// 从而获取 TCP 握手后的真实 seq / ack 值。
///
/// - SYN-ACK 的 `ack_num` 字段 = 客户端 ISN + 1，即我们的下一个 seq
/// - SYN-ACK 的 `seq`     字段 = 服务端 ISN，     即我们的 ack = seq + 1
///
/// 若 100ms 内未抓到，回退到默认值 (1, 1)。
async fn capture_syn_ack_seq(
    async_fd: &AsyncFd<Socket>,
    remote_addr: SocketAddr,
    local_port: u16,
) -> (u32, u32) {
    let timeout = Duration::from_millis(100);
    match tokio::time::timeout(timeout, async {
        loop {
            if let Ok((parsed, _)) = recv_raw(async_fd).await {
                let is_syn_ack = (parsed.flags & 0x12) == 0x12; // SYN + ACK
                if parsed.src_addr == remote_addr
                    && parsed.dst_addr.port() == local_port
                    && is_syn_ack
                {
                    let our_seq = parsed.ack; // ack_num = client ISN + 1
                    let our_ack = parsed.seq.wrapping_add(1); // seq + 1
                    return (our_seq, our_ack);
                }
            }
        }
    })
    .await
    {
        Ok(result) => {
            info!(
                "Captured SYN-ACK: our_seq={}, our_ack={}",
                result.0, result.1
            );
            result
        }
        Err(_) => {
            warn!("SYN-ACK capture timeout, falling back to seq=1, ack=1");
            (1, 1)
        }
    }
}

async fn send_raw(async_fd: &AsyncFd<Socket>, packet: &[u8], remote: SocketAddr) -> io::Result<()> {
    loop {
        let mut guard = async_fd.writable().await?;
        match guard.try_io(|inner| inner.get_ref().send_to(packet, &remote.into())) {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_would_block) => continue,
        }
    }
}

async fn recv_raw(async_fd: &AsyncFd<Socket>) -> io::Result<(ParsedPacket, usize)> {
    let mut buf = [std::mem::MaybeUninit::uninit(); 65535];
    loop {
        let mut guard = async_fd.readable().await?;
        match guard.try_io(|inner| inner.get_ref().recv_from(&mut buf)) {
            Ok(Ok((len, _addr))) => {
                let s: &[u8] =
                    unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, len) };
                if let Some(parsed) = parse_tcp_packet(s) {
                    return Ok((parsed, len));
                }
                continue;
            }
            Ok(Err(e)) => return Err(e),
            Err(_would_block) => continue,
        }
    }
}
