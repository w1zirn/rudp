use md5::{Digest, Md5};

pub fn derive_key(password: &str) -> [u8; 16] {
    let mut tmp = password.to_string();
    tmp.push_str("key1");
    let mut hasher = Md5::new();
    hasher.update(tmp.as_bytes());
    hasher.finalize().into()
}

pub fn xor_encrypt(data: &[u8], xor_key: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        out.push(b ^ xor_key[i % 16]);
    }
    out
}

pub fn xor_decrypt(data: &[u8], xor_key: &[u8; 16]) -> Vec<u8> {
    xor_encrypt(data, xor_key)
}

pub fn auth_append(data: &mut Vec<u8>) {
    let mut hasher = Md5::new();
    hasher.update(&data);
    let md5_res: [u8; 16] = hasher.finalize().into();
    data.extend_from_slice(&md5_res);
}

pub fn auth_verify(data: &mut Vec<u8>) -> bool {
    if data.len() < 16 {
        return false;
    }
    let payload_len = data.len() - 16;
    let mut hasher = Md5::new();
    hasher.update(&data[..payload_len]);
    let md5_res: [u8; 16] = hasher.finalize().into();

    if md5_res == data[payload_len..] {
        data.truncate(payload_len);
        true
    } else {
        false
    }
}

pub fn my_encrypt(data: &[u8], xor_key: &[u8; 16]) -> Vec<u8> {
    let mut buf = data.to_vec();
    auth_append(&mut buf);
    xor_encrypt(&buf, xor_key)
}

pub fn my_decrypt(data: &[u8], xor_key: &[u8; 16]) -> Option<Vec<u8>> {
    let mut buf = xor_decrypt(data, xor_key);
    if auth_verify(&mut buf) {
        Some(buf)
    } else {
        None
    }
}
