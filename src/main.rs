mod config;
mod crypto;
mod anti_replay;
mod proto;
mod network;
mod conv_manager;
mod conn_info;
mod client;
mod server;

use clap::Parser;
use config::Config;
use log::{info, LevelFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::parse();

    let log_level = match config.log_level {
        0 => LevelFilter::Off,
        1 => LevelFilter::Error,
        2 => LevelFilter::Warn,
        3 => LevelFilter::Info,
        4 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    };

    env_logger::Builder::new()
        .filter_level(log_level)
        .init();

    info!("Starting rudp...");

    let xor_key = crypto::derive_key(&config.key);

    if config.server {
        info!("Running in server mode...");
        server::run(config, xor_key).await?;
    } else if config.client {
        info!("Running in client mode...");
        client::run(config, xor_key).await?;
    } else {
        println!("Please specify --client (-c) or --server (-s)");
    }

    Ok(())
}
