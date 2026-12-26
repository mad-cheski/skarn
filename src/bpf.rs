use std::sync::Mutex;

use anyhow::{Context, Result, anyhow};
use libbpf_rs::{ErrorKind, Link, PrintLevel, ProgramMut, set_print};
use nix::unistd::Uid;

/// Observes traffic for `skarn overview` and never drops a packet.
pub(crate) mod default_xdp {
    include!(concat!(env!("OUT_DIR"), "/default_xdp.skel.rs"));
}

pub(crate) use self::default_xdp::types;

const _: () = {
    assert!(std::mem::size_of::<types::flow_key_v4>() == 16);
    assert!(std::mem::offset_of!(types::flow_key_v4, padding) == 13);
    assert!(std::mem::size_of::<types::flow_key_v6>() == 40);
    assert!(std::mem::offset_of!(types::flow_key_v6, padding) == 37);
    assert!(std::mem::size_of::<types::skarn_flow_stats>() == 32);
};

/// Stops collecting warnings after this size. A verifier log is one long message, so it is never cut.
const LOG_BYTES: usize = 64 * 1024;
static LOG: Mutex<String> = Mutex::new(String::new());

/// Keeps libbpf warnings for `load_error` instead of printing them over the interface.
pub(crate) fn collect_log() {
    set_print(Some((PrintLevel::Warn, |_, message| {
        if let Ok(mut log) = LOG.lock()
            && log.len() < LOG_BYTES
        {
            log.push_str(&message);
        }
    })));
}

pub(crate) fn load_error(error: libbpf_rs::Error) -> anyhow::Error {
    if error.kind() == ErrorKind::PermissionDenied && !Uid::effective().is_root() {
        return anyhow!("Skarn needs root privileges to use XDP. Run it with sudo.");
    }
    let log = LOG
        .lock()
        .map(|mut log| std::mem::take(&mut *log))
        .unwrap_or_default();
    let error = anyhow::Error::from(error);
    let error = match log.trim() {
        "" => error,
        log => error.context(log.to_owned()),
    };
    error.context("Failed to load the XDP program")
}

/// The program stays attached until the link is dropped.
pub(crate) fn attach_xdp(program: &ProgramMut, ifindex: u32) -> Result<Link> {
    let ifindex = i32::try_from(ifindex).context("Invalid interface index")?;
    Ok(program.attach_xdp(ifindex)?)
}
