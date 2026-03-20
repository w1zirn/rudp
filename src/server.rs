use crate::conn_info::{ConnInfo, ConnState};
use crate::config::Config;
use crate::network::{create_raw_socket, ParsedPacket, parse_tcp_packet, build_tcp_packet};
use crate::proto::{encode_packet, decode_packet};
use tokio::net::{UdpSocket, TcpListener};
use std::net::SocketAddr;
use std::time::Duration;
use socket2::{Domain, Socket};
use std::io;
use log::{info, debug, warn};
use std::os::unix::io::AsRawFd;
use tokio::io::unix::AsyncFd;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::interval;

struct ServerConn {
    info: ConnInfo,
    seq: u32,
    ack: u32,
    /// 发回给客户端时使用的源地址（本机 IP:port）
    server_addr: SocketAddr,
}

pub async fn run(config: Config, xor_key: [u8; 16]) -> io::Result<()> {
    let listen_addr: SocketAddr = config.listen_addr.parse().unwrap();
    let remote_addr: SocketAddr = config.remote_addr.parse().unwrap();

    // 占位 TCP listener，防止 OS 对客户端发 RST
    let dummy_listener = TcpListener::bind(&listen_addr).await?;
    info!("TCP listener (dummy) bound on {}", listen_addr);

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
    let async_raw_fd = Arc::new(AsyncFd::new(raw_socket)?);

    // client_addr → ServerConn
    let mut clients: HashMap<SocketAddr, ServerConn> = HashMap::new();
    // client_addr → TcpStream (to keep OS connection alive)
    let mut _tcp_streams: HashMap<SocketAddr, tokio::net::TcpStream> = HashMap::new();
    // conv_id → UDP socket（转发到后端用）
    let mut conv_to_udp: HashMap<u32, Arc<UdpSocket>> = HashMap::new();

    // 后端 UDP 回包通道：(conv_id, client_addr, data)
    let (udp_tx, mut udp_rx) = mpsc::channel::<(u32, SocketAddr, Vec<u8>)>(1024);

    // 定期清理长时间无数据的客户端（无心跳，依赖 last_recv_time）
    let mut cleanup_interval = interval(Duration::from_secs(30));
    const CONN_TIMEOUT: Duration = Duration::from_secs(120);

    loop {
        tokio::select! {
            // ── dummy accept ──
            res = dummy_listener.accept() => {
                match res {
                    Ok((stream, addr)) => {
                        debug!("TCP connection accepted from {} (will be handled via raw socket)", addr);
                        _tcp_streams.insert(addr, stream);
                    }
                    Err(e) => {
                        warn!("TCP dummy listener accept error: {}", e);
                    }
                }
            }

            // ── 收到客户端原始 TCP 包 ──────────────────────────────────────
            res = recv_raw(&async_raw_fd) => {
                if let Ok((parsed, _)) = res {
                    if parsed.dst_addr.port() != listen_addr.port() {
                        // 记录一下但不频繁打日志以免刷屏
                        continue;
                    }

                    let client_addr = parsed.src_addr;
                    let server_addr = parsed.dst_addr;

                    // 确保客户端条目存在
                    let conn = clients.entry(client_addr).or_insert_with(|| {
                        info!("New client: {}", client_addr);
                        ServerConn {
                            info: ConnInfo::new(),
                            seq: 1, 
                            ack: parsed.seq.wrapping_add(1),
                            server_addr,
                        }
                    });

                    conn.server_addr = server_addr;

                    // 更新 ack：记录对端发来的 seq 进度
                    let is_syn = (parsed.flags & 0x02) != 0;
                    let is_fin = (parsed.flags & 0x01) != 0;
                    let delta = if is_syn || is_fin { 1 } else { 0 } + parsed.payload.len() as u32;

                    if delta > 0 {
                        let next_expected_ack = parsed.seq.wrapping_add(delta);
                        if next_expected_ack > conn.ack {
                            conn.ack = next_expected_ack;
                        }
                    }

                    if parsed.payload.is_empty() {
                        // 这是一个控制包（SYN/ACK/FIN等），不需要由业务层解包，但已经更新了 seq/ack 记录
                        debug!("Control packet from {} (flags={:x}, ack_updated={})", client_addr, parsed.flags, conn.ack);
                        continue;
                    }

                    debug!("Received data packet from {} (len={}, seq={}, ack={})", client_addr, parsed.payload.len(), parsed.seq, parsed.ack);

                    // ── token 验证 + 解码 ──────────────────────────────
                    let decode_result = decode_packet(
                        &mut conn.info,
                        &parsed.payload,
                        &config.key,
                        &xor_key,
                    );

                    let (conv_id, data) = match decode_result {
                        Some(r) => r,
                        None => {
                            debug!("Invalid/unauthorized packet (len={}) from {}, dropped", parsed.payload.len(), client_addr);
                            continue;
                        }
                    };

                    // 第一次通过验证 → 标记为 Ready
                    if conn.info.state == ConnState::Idle {
                        info!("Client {} authenticated, state → Ready", client_addr);
                        conn.info.state = ConnState::Ready;
                    }

                    conn.info.last_recv_time = Some(std::time::Instant::now());

                    if data.is_empty() {
                        continue; // conv_id 有效但无数据，跳过转发
                    }

                    // ── 转发到后端 UDP ──────────────────────────────────
                    if !conv_to_udp.contains_key(&conv_id) {
                        let new_udp = match UdpSocket::bind("0.0.0.0:0").await {
                            Ok(s) => Arc::new(s),
                            Err(e) => {
                                warn!("Failed to bind UDP for conv={}: {}", conv_id, e);
                                continue;
                            }
                        };
                        conv_to_udp.insert(conv_id, new_udp.clone());

                        let tx = udp_tx.clone();
                        let udp_clone = new_udp.clone();
                        tokio::spawn(async move {
                            let mut buf = [0u8; 65535];
                            while let Ok((len, _)) = udp_clone.recv_from(&mut buf).await {
                                let _ = tx.send((conv_id, client_addr, buf[..len].to_vec())).await;
                            }
                        });
                    }

                    if let Some(udp) = conv_to_udp.get(&conv_id) {
                        let _ = udp.send_to(&data, remote_addr).await;
                        debug!("Forwarded to backend conv={} len={}", conv_id, data.len());
                    }
                }
            }

            // ── 后端 UDP 回包 → 发回客户端 ────────────────────────────────
            Some((conv_id, client_addr, udp_data)) = udp_rx.recv() => {
                if let Some(sc) = clients.get_mut(&client_addr) {
                    if sc.info.state == ConnState::Ready {
                        let payload = encode_packet(
                            &mut sc.info,
                            &config.key,
                            conv_id,
                            &udp_data,
                            &xor_key,
                        );
                        let packet = build_tcp_packet(
                            sc.server_addr,
                            client_addr,
                            &payload,
                            sc.seq,
                            sc.ack,
                            0x18, // PSH | ACK
                        );
                        sc.seq = sc.seq.wrapping_add(payload.len() as u32);
                        send_raw(&async_raw_fd, &packet, client_addr).await?;
                        debug!("Sent to client {} conv={} len={}", client_addr, conv_id, udp_data.len());
                    }
                }
            }

            // ── 定期清理长时间无数据的客户端 ──────────────────────────────
            _ = cleanup_interval.tick() => {
                let before = clients.len();
                clients.retain(|addr, sc| {
                    if let Some(t) = sc.info.last_recv_time {
                        if t.elapsed() > CONN_TIMEOUT {
                            info!("Client {} timed out (no data for {:?}), removed", addr, CONN_TIMEOUT);
                            _tcp_streams.remove(addr);
                            return false;
                        }
                    }
                    true
                });
                if clients.len() < before {
                    debug!("Cleanup: {} → {} clients", before, clients.len());
                }
            }
        }
    }
}

async fn send_raw(
    async_fd: &AsyncFd<Socket>,
    packet: &[u8],
    remote: SocketAddr,
) -> io::Result<()> {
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
