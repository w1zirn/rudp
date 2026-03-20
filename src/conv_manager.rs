use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub struct ConvManager {
    conv_to_addr: HashMap<u32, SocketAddr>,
    addr_to_conv: HashMap<SocketAddr, u32>,
    lru: VecDeque<(u32, Instant)>,
    conv_timeout: Duration,
}

impl ConvManager {
    pub fn new() -> Self {
        Self {
            conv_to_addr: HashMap::new(),
            addr_to_conv: HashMap::new(),
            lru: VecDeque::new(),
            conv_timeout: Duration::from_secs(120), // 2 minutes timeout for inactive connections
        }
    }

    pub fn get_size(&self) -> usize {
        self.conv_to_addr.len()
    }

    pub fn get_or_create_conv(&mut self, addr: SocketAddr) -> u32 {
        if let Some(&conv) = self.addr_to_conv.get(&addr) {
            self.update_active_time(conv);
            return conv;
        }

        let mut conv = rand::random::<u32>();
        while self.conv_to_addr.contains_key(&conv) || conv == 0 {
            conv = rand::random::<u32>();
        }

        self.conv_to_addr.insert(conv, addr);
        self.addr_to_conv.insert(addr, conv);
        self.lru.push_front((conv, Instant::now()));
        conv
    }

    pub fn find_addr_by_conv(&self, conv: u32) -> Option<SocketAddr> {
        self.conv_to_addr.get(&conv).copied()
    }

    pub fn update_active_time(&mut self, conv: u32) {
        if let Some(pos) = self.lru.iter().position(|&(c, _)| c == conv) {
            self.lru.remove(pos);
        }
        self.lru.push_front((conv, Instant::now()));
    }

    pub fn clear_inactive(&mut self) -> Vec<u32> {
        let now = Instant::now();
        let mut expired = Vec::new();
        while let Some(&(conv, ts)) = self.lru.back() {
            if now.duration_since(ts) > self.conv_timeout {
                self.lru.pop_back();
                if let Some(addr) = self.conv_to_addr.remove(&conv) {
                    self.addr_to_conv.remove(&addr);
                }
                expired.push(conv);
            } else {
                break;
            }
        }
        expired
    }
}
