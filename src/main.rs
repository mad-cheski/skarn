mod bpf;
mod cli;
mod metrics;
mod monitor;
mod network;
mod overview;
mod pcap;
mod sockets;

use anyhow::Result;
use clap::Parser;

use crate::cli::{Cli, Commands};

fn main() -> Result<()> {
    match Cli::parse().command {
        Commands::Overview {
            interface,
            flow_active_secs,
            flow_idle_secs,
        } => overview::run(&interface, flow_active_secs, flow_idle_secs),
    }
}
