use anyhow::{Context, Result};
use libbpf_rs::{Link, ProgramMut};

/// Observes traffic for `skarn overview` and never drops a packet.
pub(crate) mod default_xdp {
    include!(concat!(env!("OUT_DIR"), "/default_xdp.skel.rs"));
}

/// Applies source rules for `skarn run`.
pub(crate) mod filter_xdp {
    include!(concat!(env!("OUT_DIR"), "/filter_xdp.skel.rs"));
}

pub(crate) use self::default_xdp::types;

const _: () = {
    assert!(std::mem::size_of::<types::flow_key_v4>() == 16);
    assert!(std::mem::offset_of!(types::flow_key_v4, padding) == 13);
    assert!(std::mem::size_of::<types::flow_key_v6>() == 40);
    assert!(std::mem::offset_of!(types::flow_key_v6, padding) == 37);
    assert!(std::mem::size_of::<types::skarn_flow_stats>() == 32);
};

/// The program stays attached until the link is dropped.
pub(crate) fn attach_xdp(program: &ProgramMut, ifindex: u32) -> Result<Link> {
    let ifindex = i32::try_from(ifindex).context("Cant convert ifindex to i32")?;
    program
        .attach_xdp(ifindex)
        .context("Cant attach XDP object")
}
