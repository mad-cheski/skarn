use std::{env, path::PathBuf};

use libbpf_cargo::SkeletonBuilder;

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let skeleton = out.join("xdp.skel.rs");
    println!("cargo:rerun-if-changed=bpf");

    SkeletonBuilder::new()
        .source("bpf/xdp.bpf.c")
        .clang_args(["-Ibpf/include", "-mcpu=v3"])
        .obj(out.join("xdp.bpf.o"))
        .build_and_generate(skeleton)
        .unwrap();
}
