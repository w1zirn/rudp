use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(author, version, about = "udp2raw-rs", long_about = None)]
pub struct Config {
    #[arg(short = 'c', long = "client", conflicts_with = "server", help = "Client mode")]
    pub client: bool,

    #[arg(short = 's', long = "server", conflicts_with = "client", help = "Server mode")]
    pub server: bool,

    #[arg(short = 'l', long = "listen", required = true, help = "Listen address (e.g. 0.0.0.0:4096)")]
    pub listen_addr: String,

    #[arg(short = 'r', long = "remote", required = true, help = "Remote address (e.g. 127.0.0.1:7777)")]
    pub remote_addr: String,

    #[arg(short = 'k', long = "key", required = true, help = "Password/Key")]
    pub key: String,

    #[arg(long = "log-level", default_value = "4", help = "Log level (0-6)")]
    pub log_level: u8,
}
