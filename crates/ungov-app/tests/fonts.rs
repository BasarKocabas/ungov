//! Atkinson draws keys and fingerprints even when the system has fonts with the same name.

use std::fs;
use std::process::Command;

fn self_test(fontconfig: Option<&str>) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ungov-app"));
    c.arg("--font-self-test");
    if let Some(f) = fontconfig {
        c.env("FONTCONFIG_FILE", f);
    }
    let out = c.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (
        out.status.success() && text.contains("bundled fonts win"),
        text,
    )
}

#[test]
fn bundled_fonts_win_and_cover_keys() {
    let (ok, out) = self_test(None);
    assert!(ok, "{out}");
}

#[test]
fn a_system_copy_with_our_name_is_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let fonts = dir.path().join("fonts");
    fs::create_dir(&fonts).unwrap();
    // Our own file stands in for a doctored copy: same family name, loaded from disk.
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/assets/fonts/AtkinsonHyperlegibleMono-Regular.ttf"
        ),
        fonts.join("Impostor.ttf"),
    )
    .unwrap();
    let conf = dir.path().join("fonts.conf");
    fs::write(
        &conf,
        format!(
            "<?xml version=\"1.0\"?>\n<fontconfig><dir>{}</dir></fontconfig>\n",
            fonts.display()
        ),
    )
    .unwrap();
    let (ok, out) = self_test(conf.to_str());
    assert!(ok, "{out}");
}
