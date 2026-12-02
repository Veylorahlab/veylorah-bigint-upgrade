// Build guard for RUSTSEC-2026-0620 (curve25519-dalek 4.1.3, AVX-512 backend).
//
// That backend is only compiled by a nightly/dev compiler. The CMake build already refuses
// such a compiler; this script enforces the same rule for every route, including a direct
// `cargo build` in this directory. A nightly/dev compiler is accepted only when the serial
// backend is forced with `--cfg curve25519_dalek_backend="serial"` (the sanitizer build).
use std::{env, process::Command};

fn main() {
  println!("cargo:rerun-if-changed=build.rs");
  println!("cargo:rerun-if-env-changed=RUSTC");

  let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
  let output = Command::new(&rustc)
    .arg("-vV")
    .output()
    .unwrap_or_else(|e| panic!("cannot run the Rust compiler '{rustc}': {e}"));
  let text = String::from_utf8_lossy(&output.stdout);
  let release = text.lines().find_map(|line| line.strip_prefix("release: ")).unwrap_or("").trim();

  let unstable = release.is_empty() || release.contains("nightly") || release.contains("dev");
  let serial_backend =
    env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND").map(|v| v == "serial").unwrap_or(false);

  if unstable && !serial_backend {
    panic!(
      "Veylorah must be built with a stable Rust compiler (found release '{release}'). \
       A nightly/dev compiler is only allowed with \
       RUSTFLAGS='--cfg curve25519_dalek_backend=\"serial\"'. See RUSTSEC-2026-0620."
    );
  }
}
