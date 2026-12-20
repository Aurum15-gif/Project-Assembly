//! Build the ring-3 test program as a separate, fixed-address image. The
//! kernel is relocatable and must never be linked against user code.
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=fixtures/bootstrap.rs");
    println!("cargo:rerun-if-changed=fixtures/bootstrap.ld");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = out.join("bootstrap.o");
    let image = out.join("bootstrap.bin");
    let map = out.join("bootstrap.map");
    let compiled = Command::new(env::var_os("RUSTC").unwrap())
        .args([
            "--edition=2021", "--crate-type=lib", "--emit=obj", "--target=x86_64-unknown-none",
            "-Cpanic=abort", "-Copt-level=z", "-Ccodegen-units=1", "-Crelocation-model=static",
            "-Ccode-model=small", "-Crelro-level=off", "fixtures/bootstrap.rs", "-o",
        ])
        .arg(&object)
        .status()
        .expect("run the pinned compiler for the bootstrap fixture");
    assert!(compiled.success(), "compiling the bootstrap fixture failed");
    let linked = Command::new("ld.lld")
        .args(["--gc-sections", "--oformat=binary", "-T", "fixtures/bootstrap.ld", "-Map"])
        .arg(&map)
        .arg(&object)
        .arg("-o")
        .arg(&image)
        .status()
        .expect("link the bootstrap fixture");
    if !linked.success() {
        panic!("linking the bootstrap fixture failed\n{}", fs::read_to_string(map).unwrap_or_default());
    }
    let mut text = fs::read(&image).unwrap();
    assert!(!text.is_empty() && text.len() <= 0xfff, "invalid user text extent");
    text.resize(0xfff, 0);
    fs::write(image, text).unwrap();
}
