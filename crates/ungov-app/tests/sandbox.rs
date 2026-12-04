//! The network sandbox (guide 12.1, phase 9 task 1): `--sandbox-self-test` runs the real startup
//! path (bubblewrap, then the seccomp filter) and proves internet sockets are gone. A stand-in
//! Wayland socket is enough: the self-test never talks to the compositor.

use std::os::unix::net::UnixListener;
use std::process::{Command, Output};

struct Env {
    dir: tempfile::TempDir,
    _wayland: UnixListener,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let wayland = UnixListener::bind(dir.path().join("wayland-test")).unwrap();
    Env {
        dir,
        _wayland: wayland,
    }
}

fn run(env: &Env, extra_env: &[(&str, &str)]) -> (Output, String) {
    let socket = env.dir.path().join("ungov/core.sock");
    let mut c = Command::new(env!("CARGO_BIN_EXE_ungov-app"));
    c.arg("--sandbox-self-test")
        .arg(&socket)
        .env("XDG_RUNTIME_DIR", env.dir.path())
        .env("WAYLAND_DISPLAY", "wayland-test")
        .env_remove("UNGOV_SANDBOX_STAGE");
    for (k, v) in extra_env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out, text)
}

#[test]
fn self_test_proves_no_internet_sockets_and_a_private_namespace() {
    let env = env();
    let (out, text) = run(&env, &[]);
    assert!(out.status.success(), "{text}");
    for line in [
        "ok   control: socket(AF_INET) before the sandbox: created",
        "ok   seccomp filter active",
        "ok   no new privileges",
        "ok   socket(AF_INET, SOCK_STREAM): refused (EACCES)",
        "ok   socket(AF_INET6, SOCK_STREAM): refused (EACCES)",
        "ok   socket(AF_INET, SOCK_DGRAM): refused (EACCES)",
        "ok   socket(AF_INET6, SOCK_DGRAM): refused (EACCES)",
        "ok   socket(AF_NETLINK, SOCK_RAW): refused (EACCES)",
        "ok   socket(AF_PACKET, SOCK_RAW): refused (EACCES)",
        "ok   socketpair(AF_INET): refused (EACCES)",
        "ok   io_uring_setup: refused (EACCES)",
        "ok   TCP connect to 127.0.0.1:9: refused (EACCES)",
        "ok   private network namespace (only lo)",
        "ok   private PID namespace and /proc",
        "ok   socketpair(AF_UNIX) still works",
        "ok   private hostname",
        "ok   no other Unix socket in reach: none",
        "sandbox self-test: passed",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    assert!(!text.contains("FAIL"), "{text}");
    // The socket directory was created private, so it could be bound.
    let meta = std::fs::metadata(env.dir.path().join("ungov")).unwrap();
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777,
        0o700
    );
}

#[test]
fn the_inner_marker_set_by_hand_is_refused() {
    let env = env();
    // As after an earlier start, so the run gets as far as the checks.
    std::fs::create_dir(env.dir.path().join("ungov")).unwrap();
    let (out, text) = run(&env, &[("UNGOV_SANDBOX_STAGE", "inner")]);
    assert!(!out.status.success(), "{text}");
    assert!(
        text.contains("the network sandbox is not in place"),
        "{text}"
    );
    assert!(!text.contains("sandbox self-test: passed"), "{text}");
}

#[test]
fn another_programs_socket_beside_the_daemon_socket_is_refused() {
    let env = env();
    let dir = env.dir.path().join("ungov");
    std::fs::create_dir(&dir).unwrap();
    let _stray = UnixListener::bind(dir.join("other.sock")).unwrap();
    let (out, text) = run(&env, &[]);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("another program's socket"), "{text}");
}

#[test]
fn a_wayland_display_that_is_not_a_socket_is_refused() {
    let env = env();
    std::fs::write(env.dir.path().join("not-a-socket"), b"").unwrap();
    let (out, text) = run(&env, &[("WAYLAND_DISPLAY", "not-a-socket")]);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("WAYLAND_DISPLAY does not name"), "{text}");
}

#[test]
fn a_descriptor_leaked_by_the_launcher_is_closed() {
    // The launcher leaves descriptor 7 open on the host's `/`: through `/proc/self/fd/7` it would
    // reach every socket bubblewrap hides. The inner run must close it before anything else.
    let env = env();
    let socket = env.dir.path().join("ungov/core.sock");
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec 7</ && exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_ungov-app"))
        .arg("--sandbox-self-test")
        .arg(&socket)
        .env("XDG_RUNTIME_DIR", env.dir.path())
        .env("WAYLAND_DISPLAY", "wayland-test")
        .env_remove("UNGOV_SANDBOX_STAGE")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    assert!(text.contains("ok   no inherited descriptors"), "{text}");
}

#[test]
fn composer_folders_outside_home_or_holding_sockets_are_not_shared() {
    let env = env();
    let root = std::fs::canonicalize(env.dir.path()).unwrap();
    let home = root.join("home");
    let outside = root.join("outside");
    std::fs::create_dir_all(home.join(".config")).unwrap();
    std::fs::create_dir_all(home.join("Documents")).unwrap();
    std::fs::create_dir_all(home.join("Desktop")).unwrap();
    std::fs::create_dir(&outside).unwrap();
    // Like tmux's or ssh-agent's socket in the host's /tmp.
    let _host = UnixListener::bind(outside.join("agent.sock")).unwrap();
    // Downloads pointed outside home; Pictures a link to outside; Documents holds a socket.
    std::os::unix::fs::symlink(&outside, home.join("Pictures")).unwrap();
    let _doc = UnixListener::bind(home.join("Documents/app.sock")).unwrap();
    std::fs::write(
        home.join(".config/user-dirs.dirs"),
        format!(
            "XDG_DOWNLOAD_DIR=\"{}\"\nXDG_PICTURES_DIR=\"$HOME/Pictures\"\n",
            outside.display()
        ),
    )
    .unwrap();
    let home_s = home.to_str().unwrap().to_owned();
    let cfg_s = home.join(".config").to_str().unwrap().to_owned();
    let (out, text) = run(
        &env,
        &[
            ("HOME", &home_s),
            ("XDG_CONFIG_HOME", &cfg_s),
            ("XDG_DATA_HOME", &cfg_s),
        ],
    );
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("ok   no other Unix socket in reach: none"),
        "{text}"
    );
    let outside_s = outside.to_str().unwrap().to_owned();
    for skipped in ["home/Pictures", "home/Documents", outside_s.as_str()] {
        assert!(
            text.lines()
                .any(|l| l.starts_with("ungov-app: not sharing") && l.contains(skipped)),
            "{skipped} was shared:\n{text}"
        );
    }
    assert!(
        !text
            .lines()
            .any(|l| l.contains("not sharing") && l.contains("Desktop")),
        "{text}"
    );
}
