use std::net::SocketAddrV4;

use anyhow::Result;

use crate::packet::{
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_SYN, TcpHeaderFields, build_ipv4_tcp_packet,
};
use crate::raw_socket::RawSocket;
use crate::util::{next_ip_identification, pseudo_random_percent};

#[derive(Debug, Clone)]
pub struct DisguiseFlow {
    pub next_send_seq: u32,
    pub next_ack: u32,
    window_size: u16,
    ip_id_seed: u32,
    packet_index: u32,
    disguise_ack_percent: u8,
}

impl DisguiseFlow {
    pub fn new(
        next_send_seq: u32,
        next_ack: u32,
        window_size: u16,
        ip_id_seed: u32,
        disguise_ack_percent: u8,
    ) -> Self {
        Self {
            next_send_seq,
            next_ack,
            window_size,
            ip_id_seed,
            packet_index: 0,
            disguise_ack_percent,
        }
    }

    pub fn observe_peer_data(&mut self, flags: u8, sequence_number: u32, payload_len: usize) {
        self.next_ack = peer_ack_target(sequence_number, flags, payload_len);
    }

    pub fn send_payload(
        &mut self,
        sender: &RawSocket,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: &[u8],
    ) -> Result<(u32, u32)> {
        self.send_packet(sender, src, dst, TCP_FLAG_PSH | TCP_FLAG_ACK, payload)
    }

    pub fn send_ack_only(
        &mut self,
        sender: &RawSocket,
        src: SocketAddrV4,
        dst: SocketAddrV4,
    ) -> Result<(u32, u32)> {
        self.send_packet(sender, src, dst, TCP_FLAG_ACK, &[])
    }

    pub fn should_send_disguise_ack(&self, peer_seq: u32, payload_len: usize) -> bool {
        pseudo_random_percent(
            self.disguise_ack_percent,
            ((self.next_send_seq as u64) << 32)
                ^ self.next_ack as u64
                ^ peer_seq as u64
                ^ payload_len as u64
                ^ self.packet_index as u64,
        )
    }

    fn send_packet(
        &mut self,
        sender: &RawSocket,
        src: SocketAddrV4,
        dst: SocketAddrV4,
        flags: u8,
        payload: &[u8],
    ) -> Result<(u32, u32)> {
        let sequence_number = self.next_send_seq;
        let acknowledgement_number = self.next_ack;
        let packet = build_ipv4_tcp_packet(
            *src.ip(),
            *dst.ip(),
            TcpHeaderFields {
                src_port: src.port(),
                dst_port: dst.port(),
                sequence_number,
                acknowledgement_number,
                flags,
                window_size: self.window_size,
            },
            payload,
            next_ip_identification(self.ip_id_seed, self.packet_index),
        );
        sender.send_to(&packet, dst)?;
        self.next_send_seq = next_send_seq(self.next_send_seq, flags, payload.len());
        self.packet_index = self.packet_index.wrapping_add(1);
        Ok((sequence_number, acknowledgement_number))
    }
}

pub fn peer_ack_target(sequence_number: u32, flags: u8, payload_len: usize) -> u32 {
    sequence_number.wrapping_add(tcp_sequence_advance(flags, payload_len))
}

pub fn next_send_seq(sequence_number: u32, flags: u8, payload_len: usize) -> u32 {
    sequence_number.wrapping_add(tcp_sequence_advance(flags, payload_len))
}

fn tcp_sequence_advance(flags: u8, payload_len: usize) -> u32 {
    let advance = payload_len as u32;
    if flags & (TCP_FLAG_SYN | TCP_FLAG_FIN) != 0 {
        // SYN and FIN each consume 1 sequence number
        return advance.wrapping_add(1);
    }
    advance
}

#[cfg(test)]
mod tests {
    use super::{next_send_seq, peer_ack_target};
    use crate::packet::{TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_FLAG_SYN};

    #[test]
    fn next_send_seq_behavior() {
        // Pure ACK does not advance SEQ
        assert_eq!(next_send_seq(10, TCP_FLAG_ACK, 0), 10);
        // PSH+ACK with payload advances by payload len
        assert_eq!(next_send_seq(10, TCP_FLAG_PSH | TCP_FLAG_ACK, 7), 17);
        // SYN advances by 1
        assert_eq!(next_send_seq(10, TCP_FLAG_SYN, 0), 11);
    }

    #[test]
    fn peer_ack_target_tracks_payload_and_syn() {
        assert_eq!(peer_ack_target(100, TCP_FLAG_ACK, 0), 100);
        assert_eq!(peer_ack_target(100, TCP_FLAG_ACK | TCP_FLAG_PSH, 5), 105);
        assert_eq!(peer_ack_target(100, TCP_FLAG_SYN, 0), 101);
    }
}
