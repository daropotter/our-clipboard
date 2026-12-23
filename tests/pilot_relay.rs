//! Two real pilot processes over a real loopback relay process, on every system.
//! Both hold a local Idle marker from before they start, so neither ever opens a
//! clipboard, and fresh unsigned offers need no credential store.
#![cfg(feature = "clipboard")]
use std::{io::Write, path::Path, process::Command};

#[path = "support/private.rs"]
mod private;
#[path = "support/relay.rs"]
mod support;
use support::{Process, relay, states};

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

#[test]
fn two_pilot_processes_connect_calibrate_and_exit_without_a_clipboard() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let token = "a".repeat(64);
    let (_relay, port) = relay(root, &token);
    // The relay reads only a key that nobody else can.
    #[cfg(windows)]
    {
        let exposed = root.join("exposed.key");
        std::fs::copy(root.join("relay.key"), &exposed).unwrap();
        let refused = Command::new(env!("CARGO_BIN_EXE_our-clipboard"))
            .args(["relay", "--listen", "127.0.0.1:0", "--tls-cert"])
            .arg(root.join("relay.pem"))
            .arg("--tls-key")
            .arg(exposed)
            .env("OUR_CLIPBOARD_RELAY_TOKEN", &token)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(2));
    }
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
