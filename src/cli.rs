use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "skarn",
    version,
    about = "Real-time network traffic analysis powered by eBPF"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
    /// Show live information about a network interface.
    Overview {
        /// Interface to watch. By default, the one of the default route.
        #[arg(short, long)]
        interface: Option<String>,
        /// Maximum age in seconds for an active flow.
        #[arg(long, default_value_t = 5)]
        flow_active_secs: u64,
        /// Maximum age in seconds before a flow is hidden as inactive.
        #[arg(long, default_value_t = 30)]
        flow_idle_secs: u64,
    },
}
