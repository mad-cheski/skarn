include!(concat!(env!("OUT_DIR"), "/xdp.skel.rs"));

const _: () = {
    assert!(std::mem::size_of::<types::flow_key_v4>() == 16);
    assert!(std::mem::offset_of!(types::flow_key_v4, padding) == 13);
    assert!(std::mem::size_of::<types::flow_key_v6>() == 40);
    assert!(std::mem::offset_of!(types::flow_key_v6, padding) == 37);
    assert!(std::mem::size_of::<types::skarn_flow_stats>() == 32);
};
