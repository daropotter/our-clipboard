//! Two real pilot processes over a real loopback relay process, on every system.
//! Both hold a local Idle marker from before they start, so neither ever opens a
//! clipboard, and fresh unsigned offers need no credential store.
#![cfg(feature = "clipboard")]
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_secs(30);

/// A child that is always reaped, with its output collected while it runs.
struct Process {
    child: Child,
    stdout: Arc<Mutex<String>>,
    stderr: Arc<Mutex<String>>,
    readers: Vec<thread::JoinHandle<()>>,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn collect(input: impl Read + Send + 'static) -> (Arc<Mutex<String>>, thread::JoinHandle<()>) {
    let text = Arc::new(Mutex::new(String::new()));
    let shared = text.clone();
    let reader = thread::spawn(move || {
        let mut input = BufReader::new(input);
        let mut line = String::new();
        while input.read_line(&mut line).is_ok_and(|n| n > 0) {
            shared.lock().unwrap().push_str(&line);
            line.clear();
        }
    });
    (text, reader)
}
impl Process {
    fn spawn(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdout, out) = collect(child.stdout.take().unwrap());
        let (stderr, err) = collect(child.stderr.take().unwrap());
        Self {
            child,
            stdout,
            stderr,
            readers: vec![out, err],
        }
    }
    fn errors(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }
    fn stdin(&mut self) -> &mut ChildStdin {
        self.child.stdin.as_mut().unwrap()
    }
    /// The first stderr line containing `needle`.
    fn line(&mut self, needle: &str) -> String {
        let until = Instant::now() + WAIT;
        loop {
            // Only complete lines: a fingerprint must not be read halfway.
            let text = self.errors();
            if let Some(line) = text
                .split_inclusive('\n')
                .find(|l| l.ends_with('\n') && l.contains(needle))
            {
                return line.trim_end().to_owned();
            }
            let exited = self.child.try_wait().unwrap().is_some();
            assert!(
                !exited && Instant::now() < until,
                "no {needle:?} (exited: {exited}); stderr:\n{text}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }
    fn finish(&mut self) -> (ExitStatus, String, String) {
        let until = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < until,
                "did not exit; stderr:\n{}",
                self.errors()
            );
            thread::sleep(Duration::from_millis(20));
        };
        for reader in self.readers.drain(..) {
            reader.join().unwrap();
        }
        (status, self.stdout.lock().unwrap().clone(), self.errors())
    }
}

/// A headless relay on a free loopback port, with its own disposable certificate.
fn relay(directory: &Path, token: &str) -> (Process, u16) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_path = directory.join("relay.pem");
    let key_path = directory.join("relay.key");
    std::fs::write(&cert_path, certificate.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_our-clipboard"));
    command
        .args(["relay", "--listen", &format!("127.0.0.1:{port}")])
        .arg("--tls-cert")
        .arg(cert_path)
        .arg("--tls-key")
        .arg(key_path)
        .env("OUR_CLIPBOARD_RELAY_TOKEN", token);
    let mut relay = Process::spawn(command);
    let until = Instant::now() + WAIT;
    while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
        assert!(
            relay.child.try_wait().unwrap().is_none() && Instant::now() < until,
            "relay did not listen: {}",
            relay.errors()
        );
        thread::sleep(Duration::from_millis(20));
    }
    (relay, port)
}

fn pilot(directory: &Path, side: &str, port: u16, token: &str) -> Process {
    std::fs::write(directory.join(format!("idle-{side}")), []).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_our-clipboard"));
    command
        .current_dir(directory)
        .args(["pilot", "--replace-clipboard", "--status-json"])
        .args([
            "--relay",
            &format!("wss://127.0.0.1:{port}/our-clipboard/v1"),
        ])
        .args(["--relay-ca", "relay.pem", "--room", &"1".repeat(64)])
        .args(["--side", side])
        .args(["--offer", &format!("{side}.offer")])
        .args(["--peer-offer", &format!("{side}.received")])
        .args(["--idle-file", &format!("idle-{side}")])
        .args(["--pause-file", &format!("pause-{side}")])
        .args(["--max-drift-ppm", "1000", "--clock-granularity-ms", "1"])
        .args(["--ttl-ms", "1000", "--seconds", "120"])
        .env("OUR_CLIPBOARD_RELAY_TOKEN", token)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env_remove("XDG_SESSION_TYPE");
    Process::spawn(command)
}

fn states(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(|line| {
            // Every stdout byte must belong to a status record.
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(record["version"], 1);
            record["state"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn two_pilot_processes_connect_calibrate_and_exit_without_a_clipboard() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let token = "a".repeat(64);
    let (_relay, port) = relay(root, &token);
    let mut a = pilot(root, "a", port, &token);
    let mut b = pilot(root, "b", port, &token);

    let fingerprint = |process: &mut Process| {
        let line = process.line("Own PUBLIC offer saved. Fingerprint: ");
        line.rsplit_once(": ").unwrap().1.to_owned()
    };
    let (own_a, own_b) = (fingerprint(&mut a), fingerprint(&mut b));
    // Deliver each public offer whole, as a file transfer would.
    for (from, to) in [("a", "b"), ("b", "a")] {
        let part = root.join("transfer.part");
        std::fs::copy(root.join(format!("{from}.offer")), &part).unwrap();
        std::fs::rename(part, root.join(format!("{to}.received"))).unwrap();
    }
    writeln!(a.stdin(), "{own_b}").unwrap();
    writeln!(b.stdin(), "{own_a}").unwrap();

    // Hello, both clock calibrations, the quiet period and both Ready frames.
    a.line("SYNCHRONIZED:");
    b.line("SYNCHRONIZED:");
    std::fs::write(root.join("pause-a"), []).unwrap();
    let (status_a, out_a, errors_a) = a.finish();
    let (status_b, out_b, errors_b) = b.finish();

    assert!(status_a.success(), "{errors_a}");
    assert!(status_b.success(), "{errors_b}");
    assert!(errors_a.contains("PAUSED: session ended"), "{errors_a}");
    assert!(errors_b.contains("Pilot peer disconnected"), "{errors_b}");
    for errors in [&errors_a, &errors_b] {
        assert!(!errors.contains("READY:"), "a clipboard was opened");
        assert_eq!(cfg!(windows), errors.contains("WINDOWS:"), "{errors}");
    }
    let connected = [
        "starting",
        "waiting_for_peer_offer",
        "connecting",
        "synchronizing",
        "idle",
    ];
    assert_eq!(states(&out_a), [connected.as_slice(), &["paused"]].concat());
    assert_eq!(
        states(&out_b),
        [connected.as_slice(), &["disconnected", "ended"]].concat()
    );
}
