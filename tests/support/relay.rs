//! Real pilot and relay processes on loopback.
#![allow(dead_code)] // Each test binary uses its own part.
use std::{
    io::{BufRead, BufReader, Read},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    process::{Child, ChildStdin, Command, ExitStatus, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use super::private;

pub const WAIT: Duration = Duration::from_secs(30);

/// A child that is always reaped, with its output collected while it runs.
pub struct Process {
    pub child: Child,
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
    pub fn spawn(mut command: Command) -> Self {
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
    pub fn errors(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }
    pub fn stdin(&mut self) -> &mut ChildStdin {
        self.child.stdin.as_mut().unwrap()
    }
    /// The first stderr line containing `needle`.
    pub fn line(&mut self, needle: &str) -> String {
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
    pub fn finish(&mut self) -> (ExitStatus, String, String) {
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
pub fn relay(directory: &Path, token: &str) -> (Process, u16) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let certificate = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_path = directory.join("relay.pem");
    let key_path = directory.join("relay.key");
    std::fs::write(&cert_path, certificate.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    private::protect(&key_path);
    #[cfg(windows)]
    eprintln!(
        "DIAG icacls {}",
        String::from_utf8_lossy(
            &Command::new("icacls")
                .arg(&key_path)
                .output()
                .unwrap()
                .stdout
        )
    );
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

pub fn states(stdout: &str) -> Vec<String> {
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
