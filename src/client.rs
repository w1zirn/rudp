use std::io::ErrorKind;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use crate::ClientArgs;
use crate::crypto::Cipher;
use crate::flow::{DisguiseFlow, peer_ack_target};
use crate::packet::{
    TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeaderFields, build_ipv4_tcp_packet,
    flags_to_string,
};
use crate::raw_socket::{RawSocket, format_socket};
use crate::util::{generate_isn, infer_source_ip, next_ip_identification};

pub fn run(args: ClientArgs) -> Result<()> {
    let remote = SocketAddrV4::new(args.remote_ip, args.remote_port);
    let source_ip = match args.source_ip {
        Some(ip) => ip,
        None => infer_source_ip(args.remote_ip, args.remote_port)?,
    };
    let local = SocketAddrV4::new(source_ip, args.source_port);

    println!(
        "[client] local={} remote={}",
        format_socket(source_ip, args.source_port),
        format_socket(args.remote_ip, args.remote_port)
    );
    println!(
        "[client] ensure the kernel does not emit TCP RST for source port {} before running this handshake",
        args.source_port
    );

    let sender = RawSocket::tcp_sender()?;
    let receiver = RawSocket::tcp_receiver(receiver_timeout(&args))?;

    let client_isn = generate_isn(local, remote);
    let syn_packet = build_ipv4_tcp_packet(
        source_ip,
        args.remote_ip,
        TcpHeaderFields {
            src_port: args.source_port,
            dst_port: args.remote_port,
            sequence_number: client_isn,
            acknowledgement_number: 0,
            flags: TCP_FLAG_SYN,
            window_size: args.window_size,
        },
        &[],
        next_ip_identification(client_isn, 0),
    );

    let handshake_timeout = Duration::from_millis(args.timeout_ms);
    let mut buffer = [0_u8; 65_535];

    for attempt in 1..=args.syn_retries {
        println!(
            "[client] send SYN attempt={attempt} seq={client_isn} to {}",
            format_socket(args.remote_ip, args.remote_port)
        );
        sender.send_to(&syn_packet, remote)?;

        let deadline = Instant::now() + handshake_timeout;
        while Instant::now() < deadline {
            let Some(packet) = receiver.recv_tcp_filtered(&mut buffer, |p| {
                p.matches(
                    args.remote_ip,
                    source_ip,
                    args.remote_port,
                    args.source_port,
                )
            })?
            else {
                continue;
            };

            if packet.tcp.flags & TCP_FLAG_RST != 0 {
                bail!(
                    "peer {} replied with RST while waiting for SYN-ACK",
                    format_socket(packet.ip.src, packet.tcp.src_port)
                );
            }

            if packet.tcp.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK) != (TCP_FLAG_SYN | TCP_FLAG_ACK) {
                println!(
                    "[client] ignore packet flags={} seq={} ack={}",
                    flags_to_string(packet.tcp.flags),
                    packet.tcp.sequence_number,
                    packet.tcp.acknowledgement_number
                );
                continue;
            }

            if packet.tcp.acknowledgement_number != client_isn.wrapping_add(1) {
                println!(
                    "[client] ignore SYN-ACK with mismatched ack={}, expected={}",
                    packet.tcp.acknowledgement_number,
                    client_isn.wrapping_add(1)
                );
                continue;
            }

            println!(
                "[client] recv SYN-ACK seq={} ack={} window={}",
                packet.tcp.sequence_number,
                packet.tcp.acknowledgement_number,
                packet.tcp.window_size
            );

            let ack_packet = build_ipv4_tcp_packet(
                source_ip,
                args.remote_ip,
                TcpHeaderFields {
                    src_port: args.source_port,
                    dst_port: args.remote_port,
                    sequence_number: client_isn.wrapping_add(1),
                    acknowledgement_number: packet.tcp.sequence_number.wrapping_add(1),
                    flags: TCP_FLAG_ACK,
                    window_size: args.window_size,
                },
                &[],
                next_ip_identification(client_isn, 1),
            );
            sender.send_to(&ack_packet, remote)?;

            println!(
                "[client] handshake established, sent final ACK seq={} ack={}",
                client_isn.wrapping_add(1),
                packet.tcp.sequence_number.wrapping_add(1)
            );

            if let Some(udp_listen_port) = args.udp_listen_port {
                let udp_socket = bind_udp_listener(args.udp_listen_ip, udp_listen_port)?;
                let flow = DisguiseFlow::new(
                    client_isn.wrapping_add(1),
                    peer_ack_target(
                        packet.tcp.sequence_number,
                        packet.tcp.flags,
                        packet.tcp.payload.len(),
                    ),
                    args.window_size,
                    client_isn,
                    args.disguise_ack_percent,
                );
                let cipher = args.psk.as_deref().map(Cipher::new);
                return run_udp_relay(
                    &sender, &receiver, &udp_socket, local, remote, flow, cipher,
                );
            }

            if args.linger_ms > 0 {
                thread::sleep(Duration::from_millis(args.linger_ms));
            }

            if args.send_rst {
                let rst_packet = build_ipv4_tcp_packet(
                    source_ip,
                    args.remote_ip,
                    TcpHeaderFields {
                        src_port: args.source_port,
                        dst_port: args.remote_port,
                        sequence_number: client_isn.wrapping_add(1),
                        acknowledgement_number: packet.tcp.sequence_number.wrapping_add(1),
                        flags: TCP_FLAG_RST | TCP_FLAG_ACK,
                        window_size: args.window_size,
                    },
                    &[],
                    next_ip_identification(client_isn, 2),
                );
                sender.send_to(&rst_packet, remote)?;
                println!("[client] sent RST to tear down the experimental connection");
            }

            return Ok(());
        }
    }

    bail!(
        "timed out waiting for SYN-ACK from {} after {} attempt(s)",
        format_socket(args.remote_ip, args.remote_port),
        args.syn_retries
    )
}

fn receiver_timeout(args: &ClientArgs) -> Duration {
    if args.udp_listen_port.is_some() {
        Duration::from_millis(20)
    } else {
        Duration::from_millis(200)
    }
}

fn bind_udp_listener(listen_ip: std::net::Ipv4Addr, listen_port: u16) -> Result<UdpSocket> {
    let socket = UdpSocket::bind(SocketAddrV4::new(listen_ip, listen_port)).with_context(|| {
        format!(
            "failed to bind local UDP listener on {}:{}",
            listen_ip, listen_port
        )
    })?;
    socket
        .set_nonblocking(true)
        .context("failed to switch local UDP listener into nonblocking mode")?;
    println!(
        "[client] relay mode enabled, local UDP listen={}",
        format_socket(listen_ip, listen_port)
    );
    Ok(socket)
}

fn run_udp_relay(
    sender: &RawSocket,
    receiver: &RawSocket,
    udp_socket: &UdpSocket,
    local: SocketAddrV4,
    remote: SocketAddrV4,
    mut flow: DisguiseFlow,
    mut cipher: Option<Cipher>,
) -> Result<()> {
    let mut raw_buffer = [0_u8; 65_535];
    let mut udp_buffer = [0_u8; 65_535];
    let mut last_udp_peer = None::<SocketAddrV4>;

    loop {
        match udp_socket.recv_from(&mut udp_buffer) {
            Ok((size, peer)) => {
                let peer = match peer {
                    SocketAddr::V4(peer) => peer,
                    SocketAddr::V6(peer) => {
                        println!("[client] ignore IPv6 UDP peer {}", peer);
                        continue;
                    }
                };
                last_udp_peer = Some(peer);
                let payload = if let Some(ref c) = cipher {
                    c.encrypt(flow.next_send_seq, &udp_buffer[..size])?
                } else {
                    udp_buffer[..size].to_vec()
                };
                let (seq, ack) = flow.send_payload(sender, local, remote, &payload)?;
                println!(
                    "[client] udp {} bytes from {} -> raw seq={} ack={}",
                    size, peer, seq, ack
                );
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Err(err) => return Err(err).context("failed to receive local UDP payload"),
        }

        let Some(packet) = receiver.recv_tcp_filtered(&mut raw_buffer, |p| {
            p.matches(*remote.ip(), *local.ip(), remote.port(), local.port())
        })?
        else {
            continue;
        };

        if packet.tcp.flags & TCP_FLAG_RST != 0 {
            bail!(
                "peer {} replied with RST during relay",
                format_socket(packet.ip.src, packet.tcp.src_port)
            );
        }

        if packet.tcp.payload.is_empty() {
            continue;
        }

        flow.observe_peer_data(
            packet.tcp.flags,
            packet.tcp.sequence_number,
            packet.tcp.payload.len(),
        );

        let decrypted = if let Some(ref mut c) = cipher {
            match c.decrypt(packet.tcp.sequence_number, packet.tcp.payload) {
                Ok(data) => data,
                Err(e) => {
                    println!(
                        "[client] drop invalid packet seq={}: {}",
                        packet.tcp.sequence_number, e
                    );
                    continue;
                }
            }
        } else {
            packet.tcp.payload.to_vec()
        };

        if let Some(peer) = last_udp_peer {
            udp_socket
                .send_to(&decrypted, peer)
                .with_context(|| {
                    format!("failed to forward payload back to local UDP peer {}", peer)
                })?;
            println!(
                "[client] raw {} bytes seq={} ack={} -> udp {}",
                decrypted.len(),
                packet.tcp.sequence_number,
                packet.tcp.acknowledgement_number,
                peer
            );
        } else {
            println!(
                "[client] drop {} bytes from raw peer because no local UDP peer has sent data yet",
                decrypted.len()
            );
        }

        if flow.should_send_disguise_ack(packet.tcp.sequence_number, packet.tcp.payload.len()) {
            let (seq, ack) = flow.send_ack_only(sender, local, remote)?;
            println!("[client] send disguise ACK seq={} ack={}", seq, ack);
        }
    }
}
