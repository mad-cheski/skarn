use clap::{Parser, Subcommand};
use std::{ffi::OsString, net::Ipv4Addr};

#[derive(Parser, Debug)]
#[command(
    name = "skarn",
    version,
    about = "Real-time network traffic analysis powered by eBPF and XDP"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
    Run {
        #[arg(short, long)]
        interface: OsString,
        #[arg(long)]
        block_src: Vec<Ipv4Addr>,
    },
    /// Show live information about a network interface.
    Overview {
        #[arg(short, long)]
        interface: String,
        /// Maximum age in seconds for an active flow.
        #[arg(long, default_value_t = 5)]
        flow_active_secs: u64,
        /// Maximum age in seconds before a flow is hidden as inactive.
        #[arg(long, default_value_t = 30)]
        flow_idle_secs: u64,
    },
}
