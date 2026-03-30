use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use anyhow::Result;

use crate::ServerArgs;
use crate::packet::{
    TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeaderFields, build_ipv4_tcp_packet,
    flags_to_string, parse_ipv4_tcp,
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

#[derive(Debug, Clone)]
struct PendingHandshake {
    client_isn: u32,
    server_isn: u32,
    window_size: u16,
    last_syn_ack_at: Instant,
    retries: u32,
}

pub fn run(args: ServerArgs) -> Result<()> {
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

    let mut pending = HashMap::<ConnectionKey, PendingHandshake>::new();
    let mut established = 0_usize;
    let mut buffer = [0_u8; 65_535];
    let resend_interval = Duration::from_millis(args.synack_interval_ms);

    loop {
        if let Some(size) = receiver.recv(&mut buffer)? {
            if let Some(packet) = parse_ipv4_tcp(&buffer[..size]) {
                if !packet_matches_listener(
                    packet.ip.dst,
                    packet.tcp.dst_port,
                    args.listen_ip,
                    args.listen_port,
                ) {
                    continue;
                }

                let key = ConnectionKey {
                    client_ip: packet.ip.src,
                    client_port: packet.tcp.src_port,
                    server_ip: packet.ip.dst,
                    server_port: packet.tcp.dst_port,
                };

                if packet.tcp.flags & TCP_FLAG_RST != 0 {
                    pending.remove(&key);
                    println!(
                        "[server] drop state on peer RST from {}",
                        format_socket(packet.ip.src, packet.tcp.src_port)
                    );
                    continue;
                }

                if packet.tcp.flags & TCP_FLAG_SYN != 0 && packet.tcp.flags & TCP_FLAG_ACK == 0 {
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

                if packet.tcp.flags & TCP_FLAG_ACK != 0 {
                    if let Some(state) = pending.get(&key) {
                        let expected_ack = state.server_isn.wrapping_add(1);
                        let expected_seq = state.client_isn.wrapping_add(1);
                        if packet.tcp.acknowledgement_number == expected_ack
                            && packet.tcp.sequence_number == expected_seq
                        {
                            established += 1;
                            println!(
                                "[server] handshake established with {} seq={} ack={}",
                                format_socket(packet.ip.src, packet.tcp.src_port),
                                packet.tcp.sequence_number,
                                packet.tcp.acknowledgement_number
                            );
                            pending.remove(&key);

                            if args.accept_count != 0 && established >= args.accept_count {
                                println!(
                                    "[server] reached accept_count={}, exit",
                                    args.accept_count
                                );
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
    }
}

fn packet_matches_listener(
    packet_dst_ip: Ipv4Addr,
    packet_dst_port: u16,
    listen_ip: Ipv4Addr,
    listen_port: u16,
) -> bool {
    packet_dst_port == listen_port
        && (listen_ip == Ipv4Addr::UNSPECIFIED || packet_dst_ip == listen_ip)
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
