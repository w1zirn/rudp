use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::io;
use socket2::{Socket, Domain, Type, Protocol};

pub struct ParsedPacket {
    pub payload: Vec<u8>,
    pub src_addr: SocketAddr,
    pub dst_addr: SocketAddr,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
}

pub fn create_raw_socket(domain: Domain) -> io::Result<Socket> {
    Socket::new(domain, Type::RAW, Some(Protocol::TCP))
}

pub fn build_tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    seq: u32,
    ack: u32,
    flags: u8,
) -> Vec<u8> {
    match (src, dst) {
        (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) => {
            build_ipv4_tcp_packet(src_v4, dst_v4, payload, seq, ack, flags)
        }
        _ => unimplemented!("IPv6 not implemented yet"),
    }
}

fn build_ipv4_tcp_packet(
    src_v4: SocketAddrV4,
    dst_v4: SocketAddrV4,
    payload: &[u8],
    seq: u32,
    ack: u32,
    flags: u8,
) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + 20 + payload.len()];
    
    // IP Header (20 bytes)
    packet[0] = 0x45; // Version: 4, IHL: 5
    packet[1] = 0; // TOS
    let total_len = (20 + 20 + payload.len()) as u16;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[4..6].copy_from_slice(&0u16.to_be_bytes()); // ID
    packet[6..8].copy_from_slice(&0u16.to_be_bytes()); // Flags/Offset
    packet[8] = 64; // TTL
    packet[9] = 6; // Protocol: TCP
    
    let src_ip = src_v4.ip().octets();
    packet[12..16].copy_from_slice(&src_ip);
    let dst_ip = dst_v4.ip().octets();
    packet[16..20].copy_from_slice(&dst_ip);
    
    let ip_checksum = compute_checksum(&packet[0..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    
    // TCP Header (20 bytes initially)
    let tcp_start = 20;
    packet[tcp_start..tcp_start+2].copy_from_slice(&src_v4.port().to_be_bytes());
    packet[tcp_start+2..tcp_start+4].copy_from_slice(&dst_v4.port().to_be_bytes());
    packet[tcp_start+4..tcp_start+8].copy_from_slice(&seq.to_be_bytes());
    packet[tcp_start+8..tcp_start+12].copy_from_slice(&ack.to_be_bytes());
    packet[tcp_start+12] = 0x50; // Data offset: 5 (20 bytes)
    packet[tcp_start+13] = flags;
    packet[tcp_start+14..tcp_start+16].copy_from_slice(&8192u16.to_be_bytes()); // Window size
    // Urgent pointer
    packet[tcp_start+18..tcp_start+20].copy_from_slice(&0u16.to_be_bytes());
    
    // Payload
    packet[tcp_start+20..].copy_from_slice(payload);
    
    // TCP Checksum (pseudo header)
    let mut pseudo = vec![0u8; 12 + 20 + payload.len()];
    pseudo[0..4].copy_from_slice(&src_ip);
    pseudo[4..8].copy_from_slice(&dst_ip);
    pseudo[8] = 0;
    pseudo[9] = 6;
    let tcp_len = (20 + payload.len()) as u16;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    pseudo[12..].copy_from_slice(&packet[tcp_start..]);
    
    let tcp_checksum = compute_checksum(&pseudo);
    packet[tcp_start+16..tcp_start+18].copy_from_slice(&tcp_checksum.to_be_bytes());
    
    packet
}

fn compute_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        let b1 = data[i] as u32;
        let b2 = if i + 1 < data.len() { data[i + 1] as u32 } else { 0 };
        sum += (b1 << 8) | b2;
        i += 2;
    }
    while (sum >> 16) > 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn parse_tcp_packet(packet: &[u8]) -> Option<ParsedPacket> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None; // IPv6 not handled here
    }
    let ihl = (packet[0] & 0x0F) as usize * 4;
    if packet.len() < ihl + 20 {
        return None;
    }
    
    let protocol = packet[9];
    if protocol != 6 {
        return None;
    }
    
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    
    let tcp_start = ihl;
    let src_port = u16::from_be_bytes([packet[tcp_start], packet[tcp_start+1]]);
    let dst_port = u16::from_be_bytes([packet[tcp_start+2], packet[tcp_start+3]]);
    let seq = u32::from_be_bytes([packet[tcp_start+4], packet[tcp_start+5], packet[tcp_start+6], packet[tcp_start+7]]);
    let ack = u32::from_be_bytes([packet[tcp_start+8], packet[tcp_start+9], packet[tcp_start+10], packet[tcp_start+11]]);
    
    let data_offset = (packet[tcp_start+12] >> 4) as usize * 4;
    let flags = packet[tcp_start+13];
    
    let payload_start = tcp_start + data_offset;
    if packet.len() < payload_start {
        return None;
    }
    
    let payload = packet[payload_start..].to_vec();
    
    Some(ParsedPacket {
        payload,
        src_addr: SocketAddr::V4(SocketAddrV4::new(src_ip, src_port)),
        dst_addr: SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
        flags,
        seq,
        ack,
    })
}
