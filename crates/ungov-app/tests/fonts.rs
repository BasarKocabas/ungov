//! The app parses only its bundled fonts, never a system font file (RUSTSEC-2026-0192).

use std::process::Command;

fn self_test(env_fontconfig: Option<&str>) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_ungov-app"));
    c.arg("--font-self-test").env("XDG_RUNTIME_DIR", dir.path());
    match env_fontconfig {
        Some(v) => c.env("FONTCONFIG_FILE", v),
        None => c.env_remove("FONTCONFIG_FILE"),
    };
    c.output().unwrap()
}

#[test]
fn only_bundled_fonts_are_loaded() {
    // Also with a caller-supplied config pointing at the system fonts: it is replaced.
    for env in [None, Some("/etc/fonts/fonts.conf")] {
        let out = self_test(env);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("all bundled"), "{stdout}");
    }
}
