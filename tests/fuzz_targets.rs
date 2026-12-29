#![cfg(all(feature = "test-util", feature = "peppol"))]
//! The fuzz targets without the fuzzer: every seed is accepted, damaged seeds
//! panic nowhere, and every input that ever failed (`tests/fixtures/fuzz/`)
//! passes. `just fuzz` runs the coverage-guided search.

#[path = "common/fuzz_targets.rs"]
mod fuzz_targets;

use fuzz_targets::TARGETS;

#[test]
fn every_seed_is_accepted() {
    let refused: Vec<_> = TARGETS
        .iter()
        .flat_map(|t| {
            (t.seeds)()
                .into_iter()
                .enumerate()
                .map(move |seed| (t, seed))
        })
        .filter(|(target, (_, seed))| !(target.run)(seed))
        .map(|(target, (i, _))| (target.name, i))
        .collect();
    assert_eq!(refused, []);
}

#[test]
fn a_damaged_seed_panics_nowhere() {
    std::thread::scope(|threads| {
        for target in TARGETS {
            threads.spawn(|| {
                for seed in (target.seeds)() {
                    for at in (0..seed.len()).step_by(seed.len() / 64 + 1) {
                        (target.run)(&seed[..at]);
                        (target.run)(&seed[at..]);
                        let mut flipped = seed.clone();
                        flipped[at] ^= 1 << (at % 8);
                        (target.run)(&flipped);
                    }
                }
            });
        }
    });
}

/// One folder per target; the fuzzer's crash files go there unchanged.
#[test]
fn every_input_that_once_failed_passes() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/fuzz");
    for folder in std::fs::read_dir(root).into_iter().flatten() {
        let folder = folder.unwrap().path();
        let name = folder.file_name().unwrap().to_str().unwrap();
        let target = TARGETS
            .iter()
            .find(|t| t.name == name)
            .unwrap_or_else(|| panic!("{name} is no fuzz target"));
        for input in std::fs::read_dir(&folder).unwrap() {
            (target.run)(&std::fs::read(input.unwrap().path()).unwrap());
        }
    }
}
