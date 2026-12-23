use clap::{Parser, Subcommand};
use std::{ffi::OsString, net::Ipv4Addr};

#[derive(Parser, Debug)]
#[command(name = "skarn", version, about = "XDP-based firewall")]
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
}
