use crate::anti_replay::AntiReplay;
use crate::conv_manager::ConvManager;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    Idle,
    Ready,
}

pub struct ConnInfo {
    pub state: ConnState,
    pub anti_replay: AntiReplay,
    pub conv_manager: ConvManager,
    /// 最后一次收到合法数据包的时间，服务端用于超时清理
    pub last_recv_time: Option<Instant>,
}

impl ConnInfo {
    pub fn new() -> Self {
        Self {
            state: ConnState::Idle,
            anti_replay: AntiReplay::new(),
            conv_manager: ConvManager::new(),
            last_recv_time: None,
        }
    }
}
