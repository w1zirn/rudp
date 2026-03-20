use crate::conn_info::ConnInfo;
use crate::crypto::{my_decrypt, my_encrypt};
use prost::Message;

// prost build script 生成的代码
pub mod rudp {
    include!(concat!(env!("OUT_DIR"), "/rudp.rs"));
}

use rudp::Packet;

/// 生成随机长度（1-10 字节）的随机 padding
fn random_padding() -> Vec<u8> {
    let len = (rand::random::<u8>() % 10) + 1;
    (0..len).map(|_| rand::random::<u8>()).collect()
}

/// 编码并加密一个数据包
///
/// # 参数
/// - `conn_info`  : 连接状态，用于获取防重放序列号
/// - `token`      : 配置的原始密钥字符串，每包都携带
/// - `conv_id`    : 会话ID，标识对端 UDP 客户端
/// - `data`       : 实际负载
/// - `xor_key`    : 派生的加密密钥
pub fn encode_packet(
    conn_info: &mut ConnInfo,
    token: &str,
    conv_id: u32,
    data: &[u8],
    xor_key: &[u8; 16],
) -> Vec<u8> {
    let pkt = Packet {
        token: token.to_string(),
        seq: conn_info.anti_replay.next_send_seq(),
        conv_id,
        data: data.to_vec(),
        padding: random_padding(),
    };

    let mut proto_bytes = Vec::with_capacity(pkt.encoded_len());
    pkt.encode(&mut proto_bytes).expect("protobuf encode failed");

    my_encrypt(&proto_bytes, xor_key)
}

/// 解密并解码一个数据包
///
/// 流程：
/// 1. xor 解密 + md5 完整性验证
/// 2. protobuf 反序列化
/// 3. 验证 token（筛选恶意流量）
/// 4. 防重放 seq 检查
///
/// 返回 `Some((conv_id, data))` 或 `None`（任何验证失败则丢弃）
pub fn decode_packet(
    conn_info: &mut ConnInfo,
    raw_data: &[u8],
    token: &str,
    xor_key: &[u8; 16],
) -> Option<(u32, Vec<u8>)> {
    // Step 1: 解密 + 完整性校验
    let dec = my_decrypt(raw_data, xor_key)?;

    // Step 2: protobuf 反序列化
    let pkt = Packet::decode(dec.as_slice()).ok()?;

    // Step 3: token 验证 —— 不匹配则视为无关/恶意流量，直接丢弃
    if pkt.token != token {
        return None;
    }

    // Step 4: 防重放检查
    if !conn_info.anti_replay.is_valid(pkt.seq) {
        return None;
    }

    Some((pkt.conv_id, pkt.data))
}
