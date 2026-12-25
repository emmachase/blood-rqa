//! Gives the archiver's code the game data it's compiled with, from a build of the archiver:
//! RQA_DATA, or the newest in the checkout beside this repo.

use std::path::PathBuf;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-env-changed=RQA_DATA");
    let data = env::var_os("RQA_DATA").map(PathBuf::from).unwrap_or_else(|| {
        let builds = fs::read_dir("../../../rqa-klin/target/debug/build").expect("no build of reliquary-archiver, set RQA_DATA");
        builds
            .flatten()
            .map(|build| build.path().join("out"))
            .filter(|out| out.join("TextMapEN.json").exists())
            .max_by_key(|out| out.metadata().and_then(|m| m.modified()).unwrap())
            .expect("no game data in reliquary-archiver's builds, set RQA_DATA")
    });
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for file in fs::read_dir(&data).unwrap().flatten() {
        if file.path().extension().is_some_and(|e| e == "json") {
            fs::copy(file.path(), out.join(file.file_name())).unwrap();
        }
    }
    println!("cargo:rerun-if-changed={}", data.display());
}
