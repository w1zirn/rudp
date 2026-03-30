use std::net::SocketAddrV4;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

use crate::ClientArgs;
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
    let receiver = RawSocket::tcp_receiver(Duration::from_millis(200))?;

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
