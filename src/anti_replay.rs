const WINDOW_SIZE: usize = 4096;

pub struct AntiReplay {
    pub max_packet_received: u64,
    pub window: [bool; WINDOW_SIZE],
    pub next_seq: u64,
}

impl AntiReplay {
    pub fn new() -> Self {
        Self {
            max_packet_received: 0,
            window: [false; WINDOW_SIZE],
            next_seq: rand::random::<u64>() / 10,
        }
    }

    pub fn reset(&mut self) {
        self.max_packet_received = 0;
        self.window.fill(false);
    }

    pub fn next_send_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    pub fn is_valid(&mut self, seq: u64) -> bool {
        if seq == self.max_packet_received {
            return false;
        } else if seq > self.max_packet_received {
            let diff = seq - self.max_packet_received;
            if diff >= WINDOW_SIZE as u64 {
                self.window.fill(false);
                self.window[(seq % (WINDOW_SIZE as u64)) as usize] = true;
            } else {
                for i in (self.max_packet_received + 1)..seq {
                    self.window[(i % (WINDOW_SIZE as u64)) as usize] = false;
                }
                self.window[(seq % (WINDOW_SIZE as u64)) as usize] = true;
            }
            self.max_packet_received = seq;
            return true;
        } else {
            let diff = self.max_packet_received - seq;
            if diff >= WINDOW_SIZE as u64 {
                return false;
            } else {
                let idx = (seq % (WINDOW_SIZE as u64)) as usize;
                if self.window[idx] {
                    return false;
                } else {
                    self.window[idx] = true;
                    return true;
                }
            }
        }
    }
}
