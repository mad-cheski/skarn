use std::{fs, io, ptr, ptr::NonNull, sync::Mutex};

use anyhow::{Context, Result, anyhow};
use libbpf_rs::{AsRawLibbpf, ErrorKind, Link, PrintLevel, ProgramMut, libbpf_sys, set_print};
use nix::unistd::Uid;

/// Observes both directions for `skarn overview` and never drops a packet.
pub(crate) mod default {
    include!(concat!(env!("OUT_DIR"), "/default.skel.rs"));
}

pub(crate) use self::default::types;

const _: () = {
    assert!(std::mem::size_of::<types::flow_key_v4>() == 16);
    assert!(std::mem::offset_of!(types::flow_key_v4, padding) == 13);
    assert!(std::mem::size_of::<types::flow_key_v6>() == 40);
    assert!(std::mem::offset_of!(types::flow_key_v6, padding) == 37);
    assert!(std::mem::size_of::<types::skarn_flow_stats>() == 48);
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

/// Runs a program on outgoing packets, after the ones that are already attached.
/// It stays attached until the link is dropped.
pub(crate) fn attach_egress(program: &ProgramMut, ifindex: u32) -> Result<Link> {
    let ifindex = i32::try_from(ifindex).context("Invalid interface index")?;
    // libbpf-rs does not wrap TCX. The program outlives the call, and null options are valid.
    let link = unsafe {
        libbpf_sys::bpf_program__attach_tcx(
            program.as_libbpf_object().as_ptr(),
            ifindex,
            ptr::null(),
        )
    };
    let Some(link) = NonNull::new(link) else {
        let error = io::Error::last_os_error();
        let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        return Err(match kernel_version(&release) {
            Some(version) if version < (6, 6) => anyhow!("it needs Linux 6.6 or later"),
            _ => error.into(),
        });
    };
    // The link was just created and has no other owner.
    Ok(unsafe { Link::from_ptr(link) })
}

fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut numbers = release.split(|c: char| !c.is_ascii_digit());
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_kernel_version() {
        assert_eq!(kernel_version("7.4.0-3-cachyos\n"), Some((7, 4)));
        assert_eq!(kernel_version("6.10-rc1"), Some((6, 10)));
        assert!(kernel_version("6.5.13") < Some((6, 6)));
        assert_eq!(kernel_version(""), None);
    }
}
