//! Runs one target of `tests/common/fuzz_targets.rs` under libFuzzer.
//! `ASX_FUZZ_TARGET` names it; without one, the names are printed.
//! `ASX_FUZZ_SEEDS` is a folder to write the seeds to first.
//! `ASX_FUZZ_PLANT=1` makes acceptance of anything but a seed a crash: the
//! proof that mutations get through the whole parser.
#![no_main]

#[path = "../tests/common/fuzz_targets.rs"]
mod fuzz_targets;
mod reference;

use fuzz_targets::{TARGETS, Target};
use std::sync::OnceLock;

static TARGET: OnceLock<(&Target, Option<Vec<Vec<u8>>>)> = OnceLock::new();

libfuzzer_sys::fuzz_target!(
    init: {
        let name = std::env::var("ASX_FUZZ_TARGET").unwrap_or_default();
        let Some(target) = TARGETS.iter().find(|t| t.name == name) else {
            for target in TARGETS {
                println!("{}", target.name);
            }
            std::process::exit(i32::from(!name.is_empty()));
        };
        let seeds = (target.seeds)();
        if let Ok(folder) = std::env::var("ASX_FUZZ_SEEDS") {
            std::fs::create_dir_all(&folder).expect("the seed folder");
            for (i, seed) in seeds.iter().enumerate() {
                std::fs::write(format!("{folder}/seed-{i}"), seed).expect("a seed file");
            }
        }
        let planted = std::env::var_os("ASX_FUZZ_PLANT").map(|_| seeds);
        let _ = TARGET.set((target, planted));
    },
    |data: &[u8]| {
        let (target, planted) = TARGET.get().expect("initialized");
        let accepted = (target.run)(data);
        if let Some(seeds) = planted {
            assert!(!accepted || seeds.iter().any(|s| s == data), "planted");
        }
        match target.name {
            "c14n" => reference::c14n(data),
            "as2_mime" => reference::mime(data),
            _ => {}
        }
    }
);
