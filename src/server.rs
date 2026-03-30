use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::ServerArgs;
use crate::crypto::Cipher;
use crate::flow::{DisguiseFlow, peer_ack_target};
use crate::packet::{
    TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeaderFields, build_ipv4_tcp_packet,
    flags_to_string,
};
use crate::raw_socket::{RawSocket, format_socket};
use crate::util::{generate_isn, next_ip_identification};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ConnectionKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    server_ip: Ipv4Addr,
    server_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct PendingHandshake {
    client_isn: u32,
    server_isn: u32,
    window_size: u16,
    last_syn_ack_at: Instant,
    retries: u32,
}

struct EstablishedConnection {
    flow: DisguiseFlow,
    udp_socket: UdpSocket,
    cipher: Option<Cipher>,
}

pub fn run(args: ServerArgs) -> Result<()> {
    let udp_target = resolve_udp_target(&args)?;
    let sender = RawSocket::tcp_sender()?;
    let receiver = RawSocket::tcp_receiver(Duration::from_millis(args.poll_timeout_ms))?;

    println!(
        "[server] listen_ip={} listen_port={}",
        args.listen_ip, args.listen_port
    );
    println!(
        "[server] ensure the kernel does not emit TCP RST for destination port {} before running this server",
        args.listen_port
    );
    if let Some(target) = udp_target {
        println!("[server] relay mode enabled, udp target={}", target);
    }

    let mut pending = HashMap::<ConnectionKey, PendingHandshake>::new();
    let mut established_count = 0_usize;
    let mut established = HashMap::<ConnectionKey, EstablishedConnection>::new();
    let mut buffer = [0_u8; 65_535];
    let mut udp_buffer = [0_u8; 65_535];
    let resend_interval = Duration::from_millis(args.synack_interval_ms);

    loop {
        if let Some(packet) = receiver.recv_tcp_filtered(&mut buffer, |p| {
            p.matches_listener(args.listen_ip, args.listen_port)
        })? {
            let key = ConnectionKey {
                client_ip: packet.ip.src,
                client_port: packet.tcp.src_port,
                server_ip: packet.ip.dst,
                server_port: packet.tcp.dst_port,
            };

            if packet.tcp.flags & TCP_FLAG_RST != 0 {
                pending.remove(&key);
                let relay_state = established.remove(&key);
                if relay_state.is_some() {
                    println!(
                        "[server] drop established relay on peer RST from {}",
                        format_socket(packet.ip.src, packet.tcp.src_port)
                    );
                } else {
                    println!(
                        "[server] drop state on peer RST from {}",
                        format_socket(packet.ip.src, packet.tcp.src_port)
                    );
                }
                continue;
            }

            if packet.tcp.flags & TCP_FLAG_SYN != 0 && packet.tcp.flags & TCP_FLAG_ACK == 0 {
                established.remove(&key);
                let needs_refresh = pending
                    .get(&key)
                    .map(|state| state.client_isn != packet.tcp.sequence_number)
                    .unwrap_or(true);

                if needs_refresh {
                    let client = SocketAddrV4::new(packet.ip.src, packet.tcp.src_port);
                    let server = SocketAddrV4::new(packet.ip.dst, packet.tcp.dst_port);
                    let server_isn = generate_isn(server, client);
                    pending.insert(
                        key,
                        PendingHandshake {
                            client_isn: packet.tcp.sequence_number,
                            server_isn,
                            window_size: args.window_size,
                            last_syn_ack_at: Instant::now(),
                            retries: 0,
                        },
                    );
                }

                if let Some(state) = pending.get_mut(&key) {
                    send_syn_ack(&sender, key, state)?;
                    state.last_syn_ack_at = Instant::now();
                    state.retries = state.retries.saturating_add(1);
                    println!(
                        "[server] SYN from {} seq={} -> SYN-ACK seq={} ack={}",
                        format_socket(packet.ip.src, packet.tcp.src_port),
                        packet.tcp.sequence_number,
                        state.server_isn,
                        packet.tcp.sequence_number.wrapping_add(1)
                    );
                }
                continue;
            }

            if let Some(connection) = established.get_mut(&key) {
                if !packet.tcp.payload.is_empty() {
                    connection.flow.observe_peer_data(
                        packet.tcp.flags,
                        packet.tcp.sequence_number,
                        packet.tcp.payload.len(),
                    );

                    let forward_data = if let Some(ref mut c) = connection.cipher {
                        match c.decrypt(packet.tcp.sequence_number, packet.tcp.payload) {
                            Ok(data) => data,
                            Err(e) => {
                                println!(
                                    "[server] drop invalid packet from {} seq={}: {}",
                                    format_socket(packet.ip.src, packet.tcp.src_port),
                                    packet.tcp.sequence_number,
                                    e
                                );
                                continue;
                            }
                        }
                    } else {
                        packet.tcp.payload.to_vec()
                    };

                    let sent = connection
                        .udp_socket
                        .send(&forward_data)
                        .with_context(|| {
                            format!(
                                "failed to forward payload from {} to udp target",
                                format_socket(packet.ip.src, packet.tcp.src_port)
                            )
                        })?;
                    if sent != forward_data.len() {
                        bail!(
                            "short write on UDP socket: expected {}, sent {}",
                            forward_data.len(),
                            sent
                        );
                    }
                    println!(
                        "[server] raw {} bytes from {} seq={} ack={} -> udp target",
                        forward_data.len(),
                        format_socket(packet.ip.src, packet.tcp.src_port),
                        packet.tcp.sequence_number,
                        packet.tcp.acknowledgement_number
                    );

                    if connection.flow.should_send_disguise_ack(
                        packet.tcp.sequence_number,
                        packet.tcp.payload.len(),
                    ) {
                        let (seq, ack) = connection.flow.send_ack_only(
                            &sender,
                            SocketAddrV4::new(key.server_ip, key.server_port),
                            SocketAddrV4::new(key.client_ip, key.client_port),
                        )?;
                        println!("[server] send disguise ACK seq={} ack={}", seq, ack);
                    }
                }
                continue;
            }

            if packet.tcp.flags & TCP_FLAG_ACK != 0 {
                if let Some(state) = pending.get(&key).copied() {
                    let expected_ack = state.server_isn.wrapping_add(1);
                    let expected_seq = state.client_isn.wrapping_add(1);
                    if packet.tcp.acknowledgement_number == expected_ack
                        && packet.tcp.sequence_number == expected_seq
                    {
                        established_count += 1;
                        println!(
                            "[server] handshake established with {} seq={} ack={}",
                            format_socket(packet.ip.src, packet.tcp.src_port),
                            packet.tcp.sequence_number,
                            packet.tcp.acknowledgement_number
                        );
                        pending.remove(&key);

                        if let Some(target) = udp_target {
                            let connection = establish_udp_relay(
                                target,
                                key,
                                state,
                                &packet,
                                args.disguise_ack_percent,
                                args.psk.as_deref(),
                            )?;
                            established.insert(key, connection);
                        } else if args.accept_count != 0 && established_count >= args.accept_count {
                            println!("[server] reached accept_count={}, exit", args.accept_count);
                            return Ok(());
                        }
                    } else {
                        println!(
                            "[server] ignore ACK from {} flags={} seq={} ack={} expected_seq={} expected_ack={}",
                            format_socket(packet.ip.src, packet.tcp.src_port),
                            flags_to_string(packet.tcp.flags),
                            packet.tcp.sequence_number,
                            packet.tcp.acknowledgement_number,
                            expected_seq,
                            expected_ack
                        );
                    }
                }
            }
        }

        let now = Instant::now();
        let mut expired = Vec::new();

        for (key, state) in pending.iter_mut() {
            if now.duration_since(state.last_syn_ack_at) < resend_interval {
                continue;
            }

            if state.retries >= args.synack_retries {
                expired.push(*key);
                continue;
            }

            send_syn_ack(&sender, *key, state)?;
            state.last_syn_ack_at = now;
            state.retries = state.retries.saturating_add(1);
            println!(
                "[server] retransmit SYN-ACK to {} attempt={}",
                format_socket(key.client_ip, key.client_port),
                state.retries
            );
        }

        for key in expired {
            pending.remove(&key);
            println!(
                "[server] drop half-open state for {} after {} retry budget",
                format_socket(key.client_ip, key.client_port),
                args.synack_retries
            );
        }

        poll_udp_replies(&sender, &mut established, &mut udp_buffer)?;
    }
}

fn resolve_udp_target(args: &ServerArgs) -> Result<Option<SocketAddrV4>> {
    match (args.udp_target_ip, args.udp_target_port) {
        (Some(ip), Some(port)) => Ok(Some(SocketAddrV4::new(ip, port))),
        (None, None) => Ok(None),
        _ => bail!("--udp-target-ip and --udp-target-port must be set together"),
    }
}

fn establish_udp_relay(
    udp_target: SocketAddrV4,
    key: ConnectionKey,
    state: PendingHandshake,
    packet: &crate::packet::ParsedIpv4TcpPacket<'_>,
    disguise_ack_percent: u8,
    psk: Option<&str>,
) -> Result<EstablishedConnection> {
    let udp_socket =
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).with_context(|| {
            format!(
                "failed to bind relay UDP socket for client {}",
                format_socket(key.client_ip, key.client_port)
            )
        })?;
    udp_socket
        .connect(udp_target)
        .with_context(|| format!("failed to connect relay UDP socket to {}", udp_target))?;
    udp_socket
        .set_nonblocking(true)
        .context("failed to switch relay UDP socket into nonblocking mode")?;
    println!(
        "[server] relay established for {} -> udp {}",
        format_socket(key.client_ip, key.client_port),
        udp_target
    );
    Ok(EstablishedConnection {
        flow: DisguiseFlow::new(
            state.server_isn.wrapping_add(1),
            peer_ack_target(
                packet.tcp.sequence_number,
                packet.tcp.flags,
                packet.tcp.payload.len(),
            ),
            state.window_size,
            state.server_isn,
            disguise_ack_percent,
        ),
        udp_socket,
        cipher: psk.map(Cipher::new),
    })
}

fn send_syn_ack(sender: &RawSocket, key: ConnectionKey, state: &PendingHandshake) -> Result<()> {
    let packet = build_ipv4_tcp_packet(
        key.server_ip,
        key.client_ip,
        TcpHeaderFields {
            src_port: key.server_port,
            dst_port: key.client_port,
            sequence_number: state.server_isn,
            acknowledgement_number: state.client_isn.wrapping_add(1),
            flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
            window_size: state.window_size,
        },
        &[],
        next_ip_identification(state.server_isn, state.client_isn),
    );
    sender.send_to(&packet, SocketAddrV4::new(key.client_ip, key.client_port))
}

fn poll_udp_replies(
    sender: &RawSocket,
    established: &mut HashMap<ConnectionKey, EstablishedConnection>,
    udp_buffer: &mut [u8],
) -> Result<()> {
    let keys: Vec<_> = established.keys().copied().collect();
    for key in keys {
        let Some(connection) = established.get_mut(&key) else {
            continue;
        };

        match connection.udp_socket.recv(udp_buffer) {
            Ok(size) => {
                let payload = if let Some(ref c) = connection.cipher {
                    c.encrypt(connection.flow.next_send_seq, &udp_buffer[..size])?
                } else {
                    udp_buffer[..size].to_vec()
                };
                let (seq, ack) = connection.flow.send_payload(
                    sender,
                    SocketAddrV4::new(key.server_ip, key.server_port),
                    SocketAddrV4::new(key.client_ip, key.client_port),
                    &payload,
                )?;
                println!(
                    "[server] udp {} bytes for {} -> raw seq={} ack={}",
                    size,
                    format_socket(key.client_ip, key.client_port),
                    seq,
                    ack
                );
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to receive reply from udp target for {}",
                        format_socket(key.client_ip, key.client_port)
                    )
                });
            }
        }
    }
    Ok(())
}
