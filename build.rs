use std::{env, path::PathBuf};

use libbpf_cargo::SkeletonBuilder;

/// Each program serves one use, so it loads only the maps and code it needs.
const PROGRAMS: [&str; 2] = ["default_xdp", "filter_xdp"];

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=bpf");

    for program in PROGRAMS {
        SkeletonBuilder::new()
            .source(format!("bpf/{program}.bpf.c"))
            .clang_args(["-Ibpf/include", "-mcpu=v3"])
            .obj(out.join(format!("{program}.bpf.o")))
            .build_and_generate(out.join(format!("{program}.skel.rs")))
            .unwrap();
    }
}
