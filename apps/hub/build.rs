#[path = "build/assets.rs"]
mod assets;

use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../web/dist");
    println!("cargo::rerun-if-changed={}", root.display());
    let assets = assets::collect(&root).expect("Cannot embed Web assets. Run make build");

    let mut table = String::from("&[\n");
    for (url, mime) in assets {
        let path = root.join(url.trim_start_matches('/'));
        table.push_str(&format!(
            "    Asset {{ path: {url:?}, mime: {mime:?}, bytes: include_bytes!({path:?}) }},\n"
        ));
    }
    table.push_str("]\n");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("assets.rs");
    fs::write(output, table).unwrap();
}
