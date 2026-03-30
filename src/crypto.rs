use anyhow::{Result, bail};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use prost::Message;
use rand::Rng;
use sha2::{Digest, Sha256};

pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/rudp.rs"));
}

pub struct Cipher {
    cipher: ChaCha20Poly1305,
    nonce_prefix: [u8; 8],
    last_seen_seq: Option<u32>,
}

impl Cipher {
    pub fn new(psk: &str) -> Self {
        let key = Sha256::digest(format!("key:{psk}").as_bytes());
        let nonce_prefix_hash = Sha256::digest(format!("nonce:{psk}").as_bytes());
        let mut nonce_prefix = [0u8; 8];
        nonce_prefix.copy_from_slice(&nonce_prefix_hash[..8]);
        Self {
            cipher: ChaCha20Poly1305::new((&*key).into()),
            nonce_prefix,
            last_seen_seq: None,
        }
    }

    fn build_nonce(&self, seq: u32) -> Nonce {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.nonce_prefix);
        nonce_bytes[8..12].copy_from_slice(&seq.to_be_bytes());
        *Nonce::from_slice(&nonce_bytes)
    }

    pub fn encrypt(&self, seq: u32, data: &[u8]) -> Result<Vec<u8>> {
        let padding_len = rand::rng().random_range(1..=10);
        let mut padding = vec![0u8; padding_len];
        rand::rng().fill(&mut padding[..]);

        let packet = proto::Packet {
            seq,
            data: data.to_vec(),
            padding,
        };
        let plaintext = packet.encode_to_vec();

        let nonce = self.build_nonce(seq);
        self.cipher
            .encrypt(&nonce, plaintext.as_ref())
            .map_err(|e| anyhow::anyhow!("encryption failed: {}", e))
    }

    pub fn decrypt(&mut self, seq: u32, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.build_nonce(seq);
        let plaintext = self
            .cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| anyhow::anyhow!("AEAD decryption failed (tampered or wrong key)"))?;

        let packet = proto::Packet::decode(plaintext.as_slice())
            .map_err(|e| anyhow::anyhow!("protobuf decode failed: {}", e))?;

        if packet.seq != seq {
            bail!(
                "seq mismatch: protobuf seq={} but TCP seq={}",
                packet.seq,
                seq
            );
        }

        if !self.is_seq_valid(seq) {
            bail!("anti-replay check failed: seq={} is stale", seq);
        }
        self.last_seen_seq = Some(seq);

        Ok(packet.data)
    }

    fn is_seq_valid(&self, seq: u32) -> bool {
        let Some(last) = self.last_seen_seq else {
            return true;
        };
        // Use wrapping subtraction to handle overflow.
        // If diff is in [1, 2^31), seq is ahead of last — valid.
        let diff = seq.wrapping_sub(last);
        diff > 0 && diff < 0x8000_0000
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let cipher_enc = Cipher::new("test-psk");
        let mut cipher_dec = Cipher::new("test-psk");

        let data = b"hello world";
        let seq = 42;
        let ciphertext = cipher_enc.encrypt(seq, data).unwrap();
        let decrypted = cipher_dec.decrypt(seq, &ciphertext).unwrap();
        assert_eq!(decrypted, data);
    }

    #[test]
    fn decrypt_rejects_wrong_key() {
        let cipher_enc = Cipher::new("key-a");
        let mut cipher_dec = Cipher::new("key-b");

        let ciphertext = cipher_enc.encrypt(1, b"secret").unwrap();
        assert!(cipher_dec.decrypt(1, &ciphertext).is_err());
    }

    #[test]
    fn decrypt_rejects_replay() {
        let cipher_enc = Cipher::new("psk");
        let mut cipher_dec = Cipher::new("psk");

        let ct1 = cipher_enc.encrypt(10, b"first").unwrap();
        let ct2 = cipher_enc.encrypt(20, b"second").unwrap();
        let ct3 = cipher_enc.encrypt(15, b"stale").unwrap();

        cipher_dec.decrypt(10, &ct1).unwrap();
        cipher_dec.decrypt(20, &ct2).unwrap();
        // seq=15 <= last_seen=20, should be rejected
        assert!(cipher_dec.decrypt(15, &ct3).is_err());
    }

    #[test]
    fn seq_wrapping_overflow() {
        let cipher_enc = Cipher::new("psk");
        let mut cipher_dec = Cipher::new("psk");

        let seq_near_max = u32::MAX - 5;
        let seq_wrapped = 10_u32;

        let ct1 = cipher_enc.encrypt(seq_near_max, b"near-max").unwrap();
        let ct2 = cipher_enc.encrypt(seq_wrapped, b"wrapped").unwrap();

        cipher_dec.decrypt(seq_near_max, &ct1).unwrap();
        // After wrapping, seq_wrapped(10) - seq_near_max(MAX-5) = 16 — valid
        cipher_dec.decrypt(seq_wrapped, &ct2).unwrap();
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let cipher_enc = Cipher::new("psk");
        let mut cipher_dec = Cipher::new("psk");

        let mut ciphertext = cipher_enc.encrypt(1, b"data").unwrap();
        ciphertext[0] ^= 0xff;
        assert!(cipher_dec.decrypt(1, &ciphertext).is_err());
    }
}
