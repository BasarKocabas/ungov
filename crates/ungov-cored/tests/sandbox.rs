//! Hardened mode (`--tor-socks`, owner 2026-12-05): the daemon runs sandboxed (bubblewrap and
//! seccomp, no network) and reaches Tor only through the system tor's SOCKS socket, here a mock
//! that records each `CONNECT` and refuses it.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use ungov_ipc::{Client, ClientError, code};

struct Dirs {
    _tmp: tempfile::TempDir,
    data: PathBuf,
    socket: PathBuf,
    config: PathBuf,
    tor_socks: PathBuf,
}

fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().unwrap();
    let p = tmp.path().to_path_buf();
    std::fs::create_dir(p.join("tor")).unwrap();
    Dirs {
        data: p.join("data"),
        socket: p.join("run/core.sock"),
        config: p.join("cfg/config.toml"),
        tor_socks: p.join("tor/socks.sock"),
        _tmp: tmp,
    }
}

fn daemon(d: &Dirs, extra: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ungov-cored"));
    c.arg("--tor-socks")
        .arg(&d.tor_socks)
        .arg("--data-dir")
        .arg(&d.data)
        .arg("--socket")
        .arg(&d.socket)
        .arg("--config")
        .arg(&d.config)
        .args(extra)
        .env_remove("UNGOV_SANDBOX_STAGE");
    c
}

/// A SOCKS5 server on a Unix socket: user/password auth, then records `(user, host)` of each
/// `CONNECT` and answers "host unreachable". Readiness probes that only greet are ignored.
fn mock_tor(path: &Path) -> Arc<Mutex<Vec<(String, String)>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = UnixListener::bind(path).unwrap();
    let out = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let out = out.clone();
            std::thread::spawn(move || {
                let _ = serve(conn, &out);
            });
        }
    });
    seen
}

fn serve(mut s: UnixStream, out: &Mutex<Vec<(String, String)>>) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut head = [0u8; 2];
    s.read_exact(&mut head)?;
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods)?;
    s.write_all(&[5, 2])?;
    let mut b = [0u8; 2];
    s.read_exact(&mut b)?;
    let mut user = vec![0u8; b[1] as usize];
    s.read_exact(&mut user)?;
    let mut plen = [0u8; 1];
    s.read_exact(&mut plen)?;
    let mut pass = vec![0u8; plen[0] as usize];
    s.read_exact(&mut pass)?;
    s.write_all(&[1, 0])?;
    let mut req = [0u8; 5];
    s.read_exact(&mut req)?;
    assert_eq!(req[..4], [5, 1, 0, 3], "CONNECT by host name only");
    let mut host = vec![0u8; req[4] as usize];
    s.read_exact(&mut host)?;
    let mut port = [0u8; 2];
    s.read_exact(&mut port)?;
    out.lock().unwrap().push((
        String::from_utf8_lossy(&user).into_owned(),
        String::from_utf8_lossy(&host).into_owned(),
    ));
    s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0])
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn client(socket: &Path) -> Client {
    let start = Instant::now();
    loop {
        if let Ok(c) = Client::connect(socket) {
            return c;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "daemon socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn call(c: &mut Client, method: &str, params: Value) -> Result<Value, ClientError> {
    c.call(method, &params)
}

#[test]
fn self_test_passes_in_hardened_mode() {
    let d = dirs();
    let _tor = mock_tor(&d.tor_socks);
    let out = daemon(&d, &["--sandbox-self-test"]).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{text}");
    for line in [
        "ok   control: socket(AF_INET) before the sandbox: created",
        "ok   socket(AF_INET, SOCK_STREAM): refused (EACCES)",
        "ok   private network namespace (only lo)",
        "ok   private PID namespace and /proc",
        "ok   no other Unix socket in reach: none",
        "sandbox self-test: passed",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
}

#[test]
fn self_test_needs_tor_socks() {
    let out = Command::new(env!("CARGO_BIN_EXE_ungov-cored"))
        .arg("--sandbox-self-test")
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn another_socket_beside_tors_is_refused() {
    let d = dirs();
    let _tor = mock_tor(&d.tor_socks);
    let _control = UnixListener::bind(d.tor_socks.with_file_name("control")).unwrap();
    let out = daemon(&d, &["--sandbox-self-test"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("another program's socket"), "{text}");
}

#[test]
fn bridges_in_config_are_refused_in_hardened_mode() {
    let d = dirs();
    let _tor = mock_tor(&d.tor_socks);
    // As an earlier start would have created it.
    ungov_sandbox::own_dir(d.config.parent().unwrap()).unwrap();
    std::fs::write(
        &d.config,
        "bridges = [\"obfs4 192.0.2.1:443 ABCD cert=x iat-mode=0\"]\n",
    )
    .unwrap();
    let out = daemon(&d, &[]).stderr(Stdio::piped()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("tor's own configuration"), "{text}");
    // Never echoes the bridge line (R-10).
    assert!(!text.contains("192.0.2.1"), "{text}");
}

#[test]
fn hardened_daemon_reaches_relays_only_through_the_system_tor() {
    let d = dirs();
    let seen = mock_tor(&d.tor_socks);
    let _daemon = Running(
        daemon(&d, &[])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut c = client(&d.socket);
    call(&mut c, "vault.create", json!({"passphrase": "pw"})).unwrap();
    let id = call(&mut c, "identity.create", json!({"label": "a"})).unwrap();
    let n = id["id"].as_i64().unwrap();

    // Bridges are tor's business here: refused, not silently ignored.
    let mut settings = call(&mut c, "settings.get", json!({})).unwrap();
    settings["bridges"] = json!(["obfs4 192.0.2.1:443 ABCD cert=x iat-mode=0"]);
    match call(&mut c, "settings.set", settings) {
        Err(ClientError::Rpc(e)) => {
            assert_eq!(e.code, code::INVALID);
            assert!(e.message.contains("system tor"), "{}", e.message);
        }
        other => panic!("bridges accepted in hardened mode: {other:?}"),
    }

    let host = ungov_proto::OnionV3Addr::from_public_key([7; 32]).to_string();
    let url = format!("ws://{host}");
    call(
        &mut c,
        "relay.add",
        json!({"identity": n, "url": url, "read": true, "write": true}),
    )
    .unwrap();
    let start = Instant::now();
    loop {
        let got = seen.lock().unwrap().clone();
        if let Some((user, _)) = got.iter().find(|(_, h)| *h == host) {
            // Each connection carries isolation credentials (guide 8.2).
            assert!(!user.is_empty());
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "no CONNECT to the relay through the SOCKS socket: {got:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn writable_directories_must_be_ungovs_own() {
    // `--config ~/.config/ungov.toml`: the sandbox would write `~/.config` (autostart, systemd
    // user units). Refused, and the directory is left as it was.
    let d = dirs();
    let _tor = mock_tor(&d.tor_socks);
    let shared = d.config.parent().unwrap().to_path_buf();
    std::fs::create_dir_all(&shared).unwrap();
    let before = std::fs::metadata(&shared).unwrap().permissions();
    let out = daemon(&d, &["--sandbox-self-test"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("is not ungov's own directory"), "{text}");
    assert_eq!(std::fs::metadata(&shared).unwrap().permissions(), before);
    assert!(!shared.join(ungov_sandbox::OWNED_MARKER).exists());
}

#[test]
fn a_data_directory_behind_a_symbolic_link_is_refused() {
    let d = dirs();
    let _tor = mock_tor(&d.tor_socks);
    let real = d.data.with_file_name("real-data");
    std::fs::create_dir(&real).unwrap();
    std::fs::write(real.join(ungov_sandbox::OWNED_MARKER), b"").unwrap();
    std::os::unix::fs::symlink(&real, &d.data).unwrap();
    let out = daemon(&d, &["--sandbox-self-test"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("symbolic link"), "{text}");
}

#[test]
fn a_descriptor_leaked_by_the_launcher_is_closed() {
    let d = dirs();
    let _tor = mock_tor(&d.tor_socks);
    let inner = daemon(&d, &["--sandbox-self-test"]);
    let mut c = Command::new("/bin/sh");
    c.arg("-c")
        .arg("exec 7</ && exec \"$0\" \"$@\"")
        .arg(inner.get_program())
        .args(inner.get_args())
        .env_remove("UNGOV_SANDBOX_STAGE");
    let out = c.output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("ok   no inherited descriptors"), "{text}");
}
