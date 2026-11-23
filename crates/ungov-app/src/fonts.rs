//! Only our bundled fonts are ever parsed (owner decision 2026-11-23, RUSTSEC-2026-0192).
//!
//! iced builds its font database with `fontdb::load_system_fonts`, which follows
//! `FONTCONFIG_FILE`. Before iced starts, the process re-executes itself once with that variable
//! pointing at a config whose only font directory is empty, so no system font file is read.
//! (`std::env::set_var` would need `unsafe`, which the workspace denies.)

use std::borrow::Cow;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SANS: &str = "Atkinson Hyperlegible Next";
pub const MONO: &str = "Atkinson Hyperlegible Mono";

pub const BUNDLED: [&[u8]; 4] = [
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-Regular.ttf"),
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleNext-SemiBold.ttf"),
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf"),
    include_bytes!("../assets/fonts/AtkinsonHyperlegibleMono-SemiBold.ttf"),
];

/// Returns once `FONTCONFIG_FILE` points at our empty config; otherwise writes it and
/// re-executes the binary with the same arguments (never returns on success).
pub fn lock_down(runtime_dir: &Path) -> io::Result<()> {
    let base = runtime_dir.join("ungov").join("app-fonts");
    let conf = base.join("fonts.conf");
    // Written every time, so a config edited since the last start is replaced.
    write_config(&base, &conf)?;
    if std::env::var_os("FONTCONFIG_FILE").as_deref() == Some(conf.as_os_str()) {
        return Ok(());
    }
    let mut args = std::env::args_os();
    let argv0 = args.next().unwrap_or_default();
    // exec only returns on failure.
    Err(Command::new("/proc/self/exe")
        .arg0(argv0)
        .args(args)
        .env("FONTCONFIG_FILE", &conf)
        .exec())
}

fn write_config(base: &Path, conf: &Path) -> io::Result<()> {
    let empty = base.join("empty");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&empty)?;
    fs::set_permissions(base, fs::Permissions::from_mode(0o700))?;
    if fs::read_dir(&empty)?.next().is_some() {
        return Err(io::Error::other(format!(
            "{} must be empty: fonts placed there would be loaded",
            empty.display()
        )));
    }
    let dir = empty
        .to_str()
        .ok_or_else(|| io::Error::other("runtime dir is not UTF-8"))?;
    fs::write(conf, config_xml(dir))
}

fn config_xml(dir: &str) -> String {
    let dir = dir
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("<?xml version=\"1.0\"?>\n<fontconfig><dir>{dir}</dir></fontconfig>\n")
}

pub fn bundled() -> impl Iterator<Item = Cow<'static, [u8]>> {
    BUNDLED.into_iter().map(Cow::Borrowed)
}

/// Hidden `--font-self-test`: loads the bundled fonts into iced's font database and lists every
/// face. Fails if any face came from a file rather than from bytes in the binary.
pub fn self_test() -> Result<(), String> {
    use iced::advanced::graphics::text::cosmic_text::fontdb::Source;
    use iced::advanced::graphics::text::font_system;

    let mut fs = font_system()
        .write()
        .map_err(|_| "font system lock poisoned")?;
    for f in bundled() {
        fs.load_font(f);
    }
    let db = fs.raw().db();
    let mut families: Vec<String> = Vec::new();
    for face in db.faces() {
        if let Source::File(p) | Source::SharedFile(p, _) = &face.source {
            return Err(format!("font loaded from a file: {}", p.display()));
        }
        families.extend(face.families.iter().map(|(n, _)| n.clone()));
    }
    families.sort();
    families.dedup();
    for want in [SANS, MONO] {
        if !families.iter().any(|f| f == want) {
            return Err(format!("bundled font {want} missing"));
        }
    }
    println!("{} faces, all bundled: {}", db.len(), families.join(", "));
    Ok(())
}

pub fn runtime_dir() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|d| !d.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_escapes_the_path() {
        let x = config_xml("/run/a&b<c>");
        assert!(x.contains("<dir>/run/a&amp;b&lt;c&gt;</dir>"));
    }
}
