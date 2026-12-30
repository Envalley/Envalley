use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, path::Path};

use html5gum::{Token, Tokenizer};

// Only include files referenced by this build's entry page.
pub fn collect(root: &Path) -> Result<BTreeMap<String, &'static str>, String> {
    for dir in [root, &root.join("assets")] {
        if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err(format!("Expected a directory at {}", dir.display()));
        }
    }
    let entry = root.join("index.html");
    check_file(&entry)?;
    let html = fs::read_to_string(entry).map_err(|e| e.to_string())?;
    let mut assets = BTreeMap::new();
    let mut has_script = false;
    let mut has_css = false;
    for token in Tokenizer::new(html.as_str()) {
        let Token::StartTag(tag) = token.unwrap() else {
            continue;
        };
        for (attr, value) in tag.attributes {
            if attr != b"src" && attr != b"href" {
                continue;
            }
            let url = std::str::from_utf8(&value).map_err(|e| e.to_string())?;
            let Some((name, ext)) = url
                .strip_prefix("/assets/")
                .and_then(|s| s.rsplit_once('.'))
            else {
                return Err(format!("Expected a local Web asset: {url}"));
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(format!("Invalid Web asset name: {url}"));
            }
            let mime = match (tag.name.as_slice(), attr.as_slice(), ext) {
                (b"script", b"src", "js") => {
                    has_script = true;
                    "text/javascript"
                }
                (b"link", b"href", "css") => {
                    has_css = true;
                    "text/css"
                }
                _ => return Err(format!("Unexpected Web resource: {url}")),
            };
            check_file(&root.join(&url[1..]))?;
            if !name
                .strip_prefix("index-")
                .is_some_and(|hash| hash.len() == 8)
            {
                return Err(format!("Expected a fingerprinted Vite asset: {url}"));
            }
            assets.insert(url.to_owned(), mime);
        }
    }
    if !has_script || !has_css {
        return Err("index.html must reference JavaScript and CSS".into());
    }
    // Reject extra output in either directory, including copied files and split chunks.
    for (dir, prefix) in [(root, ""), (&root.join("assets"), "/assets")] {
        for entry in dir.read_dir().map_err(|e| e.to_string())? {
            let name = entry.map_err(|e| e.to_string())?.file_name();
            let url = format!("{prefix}/{}", name.to_string_lossy());
            if !matches!(url.as_str(), "/index.html" | "/assets") && !assets.contains_key(&url) {
                return Err(format!("Web asset is not linked from index.html: {url}"));
            }
        }
    }
    Ok(assets)
}

fn check_file(path: &Path) -> Result<(), String> {
    let meta = path
        .symlink_metadata()
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() == 0 {
        return Err(format!(
            "Expected a nonempty regular file with one link at {}",
            path.display()
        ));
    }
    Ok(())
}
