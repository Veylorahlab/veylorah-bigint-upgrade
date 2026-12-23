//! Runs `fcmp-vectors` as built from this tree and compares what it prints with the vectors
//! written by the crypto-bigint 0.5.5 build.

use std::process::Command;

/// Written by `fcmp-vectors` built against the baseline (see `compare-with-baseline.sh`).
const BASELINE: &str = include_str!("../baseline-0.5.5.txt");

#[test]
fn byte_identical_to_the_0_5_5_baseline() {
  let output = Command::new(env!("CARGO_BIN_EXE_fcmp-vectors")).output().unwrap();
  assert!(output.status.success(), "fcmp-vectors failed: {}", String::from_utf8_lossy(&output.stderr));
  let actual = String::from_utf8(output.stdout).unwrap();

  assert!(BASELINE.lines().count() > 4000, "baseline-0.5.5.txt is incomplete");
  for (i, (expected, actual)) in BASELINE.lines().zip(actual.lines()).enumerate() {
    assert_eq!(expected, actual, "vectors differ from baseline-0.5.5.txt at line {}", i + 1);
  }
  assert_eq!(BASELINE.lines().count(), actual.lines().count());
  assert_eq!(BASELINE, actual);
}

#[test]
fn every_proof_in_the_baseline_verified() {
  // The baseline itself must record that each proof and signature verified, and that no proof
  // verified for a transaction other than its own
  assert_eq!(BASELINE.lines().filter(|line| line.ends_with(".verified = true")).count(), 8);
  assert!(!BASELINE.lines().any(|line| line.ends_with(".verified = false")));
  assert!(!BASELINE.lines().any(|line| line.ends_with(".verified_for_other_transaction = true")));
}
