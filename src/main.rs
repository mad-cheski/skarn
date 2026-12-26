mod bpf;
mod cli;
mod firewall;
mod metrics;
mod monitor;
mod network;
mod overview;
mod pcap;

use std::ffi::OsStr;
use std::mem::MaybeUninit;
use std::net::Ipv4Addr;
use std::sync::mpsc;

use anyhow::{Result, anyhow};

use clap::Parser;
use cli::Cli;

use crate::cli::Commands;
use crate::firewall::Firewall;
use crate::metrics::Metrics;

fn main() -> Result<()> {
    match Cli::parse().command {
        Commands::Run {
            interface,
            block_src,
        } => run(&interface, block_src),
        Commands::Overview {
            interface,
            flow_active_secs,
            flow_idle_secs,
        } => overview::run(&interface, flow_active_secs, flow_idle_secs),
    }
}

fn run(interface: &OsStr, block_src: Vec<Ipv4Addr>) -> Result<()> {
    let (tx, rx) = mpsc::channel::<()>();

    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })?;

    let mut object = MaybeUninit::uninit();
    let mut firewall = Firewall::load(&mut object)?;
    for ip in block_src {
        firewall.add_ipv4_src_rule(ip, firewall::Action::Drop)?;
    }
    firewall.attach(interface)?;

    println!("XDP Program attached");

    let traffic_counter = firewall.traffic_counter()?;
    let metrics = Metrics::new();
    let collector = metrics.start(
        move || traffic_counter.read(),
        rx,
        |metrics| {
            let snapshot = metrics.snapshot()?;
            println!(
                "Packets: {} | PPS: {:.0} | Bytes: {}",
                snapshot.packets, snapshot.current.pps, snapshot.bytes
            );
            Ok(())
        },
    );

    collector
        .join()
        .map_err(|_| anyhow!("Metrics collector thread panicked"))?
}
