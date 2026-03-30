use std::net::Ipv4Addr;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

const IPV4_HEADER_LEN: usize = 20;
const TCP_HEADER_LEN: usize = 20;

#[derive(Debug, Clone, Copy)]
pub struct TcpHeaderFields {
    pub src_port: u16,
    pub dst_port: u16,
    pub sequence_number: u32,
    pub acknowledgement_number: u32,
    pub flags: u8,
    pub window_size: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Ipv4Header {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

#[derive(Debug, Clone, Copy)]
pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub sequence_number: u32,
    pub acknowledgement_number: u32,
    pub flags: u8,
    pub window_size: u16,
    pub _payload: &'a [u8],
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedIpv4TcpPacket<'a> {
    pub ip: Ipv4Header,
    pub tcp: TcpSegment<'a>,
}

pub fn build_ipv4_tcp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    tcp: TcpHeaderFields,
    payload: &[u8],
    identification: u16,
) -> Vec<u8> {
    let total_len = IPV4_HEADER_LEN + TCP_HEADER_LEN + payload.len();
    let mut packet = vec![0_u8; total_len];

    packet[0] = (4 << 4) | 5;
    packet[1] = 0;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&identification.to_be_bytes());
    packet[6..8].copy_from_slice(&0_u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = libc::IPPROTO_TCP as u8;
    packet[12..16].copy_from_slice(&src_ip.octets());
    packet[16..20].copy_from_slice(&dst_ip.octets());
    let ip_checksum = checksum(&[&packet[..IPV4_HEADER_LEN]]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let tcp_offset = IPV4_HEADER_LEN;
    packet[tcp_offset..tcp_offset + 2].copy_from_slice(&tcp.src_port.to_be_bytes());
    packet[tcp_offset + 2..tcp_offset + 4].copy_from_slice(&tcp.dst_port.to_be_bytes());
    packet[tcp_offset + 4..tcp_offset + 8].copy_from_slice(&tcp.sequence_number.to_be_bytes());
    packet[tcp_offset + 8..tcp_offset + 12]
        .copy_from_slice(&tcp.acknowledgement_number.to_be_bytes());
    packet[tcp_offset + 12] = 5 << 4;
    packet[tcp_offset + 13] = tcp.flags;
    packet[tcp_offset + 14..tcp_offset + 16].copy_from_slice(&tcp.window_size.to_be_bytes());
    packet[tcp_offset + 18..tcp_offset + 20].copy_from_slice(&0_u16.to_be_bytes());

    packet[tcp_offset + TCP_HEADER_LEN..].copy_from_slice(payload);

    let pseudo = pseudo_header(src_ip, dst_ip, (TCP_HEADER_LEN + payload.len()) as u16);
    let tcp_checksum = checksum(&[&pseudo, &packet[tcp_offset..]]);
    packet[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_checksum.to_be_bytes());

    packet
}

pub fn parse_ipv4_tcp(packet: &[u8]) -> Option<ParsedIpv4TcpPacket<'_>> {
    if packet.len() < IPV4_HEADER_LEN + TCP_HEADER_LEN {
        return None;
    }

    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }

    let header_len = ((packet[0] & 0x0f) as usize) * 4;
    if header_len < IPV4_HEADER_LEN || packet.len() < header_len + TCP_HEADER_LEN {
        return None;
    }

    if packet[9] != libc::IPPROTO_TCP as u8 {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x1fff != 0 {
        return None;
    }

    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < header_len + TCP_HEADER_LEN || packet.len() < total_len {
        return None;
    }

    let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let tcp = &packet[header_len..total_len];
    let tcp_header_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_header_len < TCP_HEADER_LEN || tcp.len() < tcp_header_len {
        return None;
    }

    Some(ParsedIpv4TcpPacket {
        ip: Ipv4Header { src, dst },
        tcp: TcpSegment {
            src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
            sequence_number: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            acknowledgement_number: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            flags: tcp[13],
            window_size: u16::from_be_bytes([tcp[14], tcp[15]]),
            _payload: &tcp[tcp_header_len..],
        },
    })
}

impl<'a> ParsedIpv4TcpPacket<'a> {
    pub fn matches(
        &self,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        self.ip.src == src_ip
            && self.ip.dst == dst_ip
            && self.tcp.src_port == src_port
            && self.tcp.dst_port == dst_port
    }

    pub fn matches_listener(&self, listen_ip: Ipv4Addr, listen_port: u16) -> bool {
        self.tcp.dst_port == listen_port
            && (listen_ip.is_unspecified() || self.ip.dst == listen_ip)
    }
}

pub fn flags_to_string(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & TCP_FLAG_FIN != 0 {
        parts.push("FIN");
    }
    if flags & TCP_FLAG_SYN != 0 {
        parts.push("SYN");
    }
    if flags & TCP_FLAG_RST != 0 {
        parts.push("RST");
    }
    if flags & TCP_FLAG_PSH != 0 {
        parts.push("PSH");
    }
    if flags & TCP_FLAG_ACK != 0 {
        parts.push("ACK");
    }

    if parts.is_empty() {
        "NONE".to_string()
    } else {
        parts.join("|")
    }
}

fn pseudo_header(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, tcp_len: u16) -> [u8; 12] {
    let mut pseudo = [0_u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.octets());
    pseudo[4..8].copy_from_slice(&dst_ip.octets());
    pseudo[8] = 0;
    pseudo[9] = libc::IPPROTO_TCP as u8;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    pseudo
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;

    for part in parts {
        let mut iter = part.chunks_exact(2);
        for chunk in &mut iter {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }

        let rem = iter.remainder();
        if let [last] = rem {
            sum += u16::from_be_bytes([*last, 0]) as u32;
        }
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    !(sum as u16)
}
