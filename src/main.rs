mod bpf;
mod cli;
mod firewall;
mod metrics;

use std::mem::MaybeUninit;
use std::sync::mpsc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

use anyhow::Result;

use clap::Parser;
use cli::Cli;

use crate::cli::Commands::Run;
use crate::firewall::Firewall;

fn main() -> Result<()> {
    let (tx, rx) = mpsc::channel::<()>();

    ctrlc::set_handler(move || {
        let _ = tx.send(());
    })?;

    let cli = Cli::parse();

    let mut object = MaybeUninit::uninit();
    let firewall = match cli.command {
        Run {
            interface,
            block_src,
        } => {
            let mut fw = Firewall::load(&mut object)?;
            for ip in block_src {
                fw.add_ipv4_src_rule(ip, firewall::Action::Drop)?;
            }
            fw.attach(&interface)?;
            fw
        }
    };

    println!("XDP Program attached");

    let mut previus_count = firewall.packet_count()?;
    let mut previus_time = Instant::now();

    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(()) => break,
            Err(RecvTimeoutError::Disconnected) => {
                anyhow::bail!("Shutdown channel disconnected");
            }
            Err(RecvTimeoutError::Timeout) => {
                let current_count = firewall.packet_count()?;
                let current_time = Instant::now();
                let packets = current_count.saturating_sub(previus_count);
                let elapsed = current_time.duration_since(previus_time).as_secs_f64();

                let pps = packets as f64 / elapsed;

                previus_count = current_count;
                previus_time = current_time;

                println!("Packets: {current_count} | PPS: {pps:.0}");
            }
        }
    }
    rx.recv()?;

    Ok(())
}
