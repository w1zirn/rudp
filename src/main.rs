mod client;
mod crypto;
mod flow;
mod packet;
mod raw_socket;
mod server;
mod util;

use std::net::Ipv4Addr;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Use raw sockets to replay the TCP handshake and relay disguised payloads."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Client(ClientArgs),
    Server(ServerArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ClientArgs {
    #[arg(long)]
    pub remote_ip: Ipv4Addr,
    #[arg(long)]
    pub remote_port: u16,
    #[arg(long)]
    pub source_ip: Option<Ipv4Addr>,
    #[arg(long)]
    pub source_port: u16,
    #[arg(long, default_value_t = 1_500)]
    pub timeout_ms: u64,
    #[arg(long, default_value_t = 3)]
    pub syn_retries: u32,
    #[arg(long, default_value_t = 64_240)]
    pub window_size: u16,
    #[arg(long, default_value_t = 0)]
    pub linger_ms: u64,
    #[arg(long, default_value_t = false)]
    pub send_rst: bool,
    #[arg(long)]
    pub udp_listen_port: Option<u16>,
    #[arg(long, default_value_t = Ipv4Addr::LOCALHOST)]
    pub udp_listen_ip: Ipv4Addr,
    #[arg(long, default_value_t = 10)]
    pub disguise_ack_percent: u8,
    #[arg(long)]
    pub psk: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct ServerArgs {
    #[arg(long, default_value_t = Ipv4Addr::UNSPECIFIED)]
    pub listen_ip: Ipv4Addr,
    #[arg(long)]
    pub listen_port: u16,
    #[arg(long, default_value_t = 250)]
    pub poll_timeout_ms: u64,
    #[arg(long, default_value_t = 1_000)]
    pub synack_interval_ms: u64,
    #[arg(long, default_value_t = 5)]
    pub synack_retries: u32,
    #[arg(long, default_value_t = 64_240)]
    pub window_size: u16,
    #[arg(long, default_value_t = 1)]
    pub accept_count: usize,
    #[arg(long)]
    pub udp_target_ip: Option<Ipv4Addr>,
    #[arg(long)]
    pub udp_target_port: Option<u16>,
    #[arg(long, default_value_t = 10)]
    pub disguise_ack_percent: u8,
    #[arg(long)]
    pub psk: Option<String>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Client(args) => client::run(args),
        Command::Server(args) => server::run(args),
    }
}
