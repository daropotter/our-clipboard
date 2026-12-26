#![cfg(feature = "os-keyring")]
use std::process::Command;

#[cfg(target_os = "linux")]
#[path = "identity/linux_store.rs"]
mod linux_store;

#[path = "support/private.rs"]
#[cfg(feature = "clipboard")]
mod private;
#[path = "support/relay.rs"]
#[cfg(all(windows, feature = "clipboard"))]
mod relay;

fn unique_profile() -> String {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).unwrap();
    format!(
        "fixture-{:x}",
        u128::from_le_bytes({
            let mut n = [0; 16];
            n[..12].copy_from_slice(&nonce);
            n
        })
    )
}

fn executable() -> std::ffi::OsString {
    std::env::var_os("OUR_CLIPBOARD_TEST_CLI")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_our-clipboard").into())
}

struct Cleanup(String);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for item in ["client-v1", "relay-token-v1"] {
            let user = format!("{item}:{}", self.0);
            #[cfg(target_os = "linux")]
            linux_store::delete(&user);
            #[cfg(not(target_os = "linux"))]
            if let Ok(entry) = keyring::Entry::new("org.daropotter.our-clipboard", &user) {
                let _ = entry.delete_credential();
            }
        }
    }
}

#[test]
#[ignore = "writes an ephemeral credential; use disposable OS/Secret Service stores"]
fn client_identity_survives_process_restarts() {
    check_native_identity(false);
}

#[cfg(feature = "clipboard")]
#[test]
#[ignore = "writes an ephemeral credential; use disposable OS/Secret Service stores"]
fn native_preflight_reads_persistent_identity_and_peer_trust() {
    check_native_identity(true);
}

fn check_native_identity(check_preflight: bool) {
    #[cfg(not(feature = "clipboard"))]
    assert!(!check_preflight);
    let profile = unique_profile();
    let config = tempfile::tempdir().unwrap();
    let executable = executable();
    let _cleanup = Cleanup(profile.clone());
    let call = |action| {
        Command::new(&executable)
            .args(["identity", action, "--profile", profile.as_str()])
            .env("OUR_CLIPBOARD_CONFIG_DIR", config.path())
            .output()
            .unwrap()
    };
    let first = call("init");
    assert!(
        first.status.success(),
        "credential initialization failed (details omitted)"
    );
    let second = call("show");
    assert!(
        second.status.success(),
        "identity reload failed (details omitted)"
    );
    let repeated = call("init");
    assert!(repeated.status.success());
    assert!(
        first.stdout == second.stdout && second.stdout == repeated.stdout,
        "public identity changed after restart"
    );
    assert!(
        String::from_utf8(first.stdout)
            .unwrap()
            .contains("ed25519-sha256-v1:")
    );
    // The config directory has public metadata and a lock only; secrets live in the OS store.
    let mut files = std::fs::read_dir(config.path().join(&profile))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    files.sort();
    assert_eq!(files, ["device.pub", "identity.lock"]);
    // Explicit peer approval is signed by the actual OS-store owner key and is
    // authenticated again by a different process. No clipboard or sockets needed.
    use our_clipboard::{
        events::SessionId,
        identity::DeviceIdentity,
        transport::outbound::{RelayIdentity, Room, Side, SignedRelayOffer},
    };
    use std::{io::Write, process::Stdio};
    let remote = DeviceIdentity::generate().unwrap();
    let room = Room::parse(&"1".repeat(64)).unwrap();
    let signed = SignedRelayOffer::new(
        &remote,
        SessionId::random().unwrap(),
        room,
        Side::B,
        &RelayIdentity::generate().unwrap().public_offer(),
    )
    .unwrap();
    let offer = config.path().join("peer.offer");
    std::fs::write(&offer, signed.to_wire()).unwrap();
    let peer_call = |action: &str, confirmation: Option<&str>| {
        let mut command = Command::new(&executable);
        command
            .args(["peer", action, "--profile", &profile, "--name", "remote"])
            .env("OUR_CLIPBOARD_CONFIG_DIR", config.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if action == "trust" {
            command.args([
                "--offer",
                offer.to_str().unwrap(),
                "--room",
                &"1".repeat(64),
                "--side",
                "b",
            ]);
        }
        let mut child = command.spawn().unwrap();
        if let Some(text) = confirmation {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(format!("{text}\n").as_bytes())
                .unwrap();
        }
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    };
    let pin = config.path().join(&profile).join("peers/remote.pin");
    assert_eq!(peer_call("show", None).status.code(), Some(2));
    assert_eq!(peer_call("trust", Some("yes")).status.code(), Some(2));
    assert!(!pin.exists(), "failed approval created trust");
    let fingerprint = remote.id().fingerprint();
    let approved = peer_call("trust", Some(&fingerprint));
    assert!(
        approved.status.success(),
        "explicit peer approval failed (details omitted)"
    );
    let original = std::fs::read(&pin).unwrap();
    let shown = peer_call("show", None);
    assert!(shown.status.success());
    assert!(
        String::from_utf8(shown.stdout)
            .unwrap()
            .contains(&fingerprint)
    );
    #[cfg(feature = "clipboard")]
    if check_preflight {
        let launch = config.path().join("launch.json");
        let data = serde_json::json!({"version":1,"relay":"wss://relay.invalid/our-clipboard/v1","room":"1".repeat(64),"side":"a","identity_profile":profile,"peer_name":"remote","offer":"own.offer","peer_offer":"pending.offer","max_drift_ppm":1000,"clock_granularity_ms":1});
        std::fs::write(&launch, data.to_string()).unwrap();
        private::protect(&launch);
        let checked = preflight(&executable, config.path());
        assert!(
            checked.status.success(),
            "Native local preflight failed (details omitted)"
        );
        let text = String::from_utf8(checked.stdout).unwrap();
        assert!(text.contains("LOCAL PREFLIGHT PASSED") && text.contains(&fingerprint));
        assert!(!config.path().join("own.offer").exists());
        assert!(!config.path().join("pending.offer").exists());
        assert_eq!(std::fs::read(&pin).unwrap(), original);
    }
    assert_eq!(
        peer_call("trust", Some(&fingerprint)).status.code(),
        Some(2)
    );
    assert_eq!(
        std::fs::read(&pin).unwrap(),
        original,
        "existing pin was replaced"
    );
    std::fs::write(&pin, b"corrupt").unwrap();
    assert_eq!(peer_call("show", None).status.code(), Some(2));
    assert_eq!(
        peer_call("trust", Some(&fingerprint)).status.code(),
        Some(2)
    );
    assert_eq!(std::fs::read(&pin).unwrap(), b"corrupt");
    #[cfg(feature = "clipboard")]
    if check_preflight {
        let rejected = preflight(&executable, config.path());
        assert_eq!(rejected.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&rejected.stdout).contains("LOCAL PREFLIGHT PASSED"));
        assert_eq!(std::fs::read(&pin).unwrap(), b"corrupt");

        // A valid credential and approval must not cause missing metadata to be repaired.
        std::fs::write(&pin, &original).unwrap();
        let profile_dir = config.path().join(&profile);
        let lock = profile_dir.join("identity.lock");
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(preflight(&executable, config.path()).status.code(), Some(2));
        assert!(!lock.exists(), "preflight recreated the profile lock");
        assert_eq!(std::fs::read(&pin).unwrap(), original);

        let saved = config.path().join("saved-profile");
        std::fs::rename(&profile_dir, &saved).unwrap();
        assert_eq!(preflight(&executable, config.path()).status.code(), Some(2));
        assert!(
            !profile_dir.exists(),
            "preflight recreated the profile directory"
        );
        assert_eq!(
            std::fs::read(saved.join("peers/remote.pin")).unwrap(),
            original
        );
        assert!(!config.path().join("own.offer").exists());
        assert!(!config.path().join("pending.offer").exists());
    }
}

/// Identity profiles, peer approvals, admission state and launch files on
/// Windows: two real pilots use them. Both hold an Idle marker from the start, so
/// neither opens a clipboard.
#[cfg(all(windows, feature = "clipboard"))]
#[test]
#[ignore = "writes ephemeral credentials; use disposable OS stores"]
fn windows_pilots_run_with_identity_profiles_and_launch_files() {
    use std::io::Write;
    let profiles = [unique_profile(), unique_profile()];
    let _cleanup = profiles.clone().map(Cleanup);
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let config = root.join("identities");
    let token = "a".repeat(64);
    let room = "1".repeat(64);
    let (_relay, port) = relay::relay(root, &token);
    let address = format!("wss://127.0.0.1:{port}/our-clipboard/v1");
    let call = |arguments: &[&str]| {
        let mut command = Command::new(executable());
        command
            .args(arguments)
            .current_dir(root)
            .env("OUR_CLIPBOARD_CONFIG_DIR", &config)
            .env("OUR_CLIPBOARD_RELAY_TOKEN", &token);
        command
    };
    let fingerprints = profiles.clone().map(|profile| {
        let made = call(&["identity", "init", "--profile", &profile])
            .output()
            .unwrap();
        assert!(made.status.success(), "identity init failed");
        let text = String::from_utf8(made.stdout).unwrap();
        let at = text.find("ed25519-sha256-v1:").unwrap();
        text[at..].split_whitespace().next().unwrap().to_owned()
    });
    let sides = ["a", "b"];
    let finish = |mut a: relay::Process, mut b: relay::Process| {
        a.line("SYNCHRONIZED:");
        b.line("SYNCHRONIZED:");
        std::fs::write(root.join("pause-a"), []).unwrap();
        let (status_a, _, errors_a) = a.finish();
        let (status_b, _, errors_b) = b.finish();
        assert!(status_a.success(), "{errors_a}");
        assert!(status_b.success(), "{errors_b}");
        for errors in [errors_a, errors_b] {
            assert!(!errors.contains("READY:"), "a clipboard was opened");
        }
        std::fs::remove_file(root.join("pause-a")).unwrap();
    };
    for side in sides {
        std::fs::write(root.join(format!("idle-{side}")), []).unwrap();
    }

    // Fresh signed offers: the identity profile alone.
    let signed = [0, 1].map(|i| {
        let side = sides[i];
        let mut command = call(&["pilot", "--replace-clipboard", "--relay", &address]);
        command
            .args(["--relay-ca", "relay.pem", "--room", &room, "--side", side])
            .args(["--identity-profile", &profiles[i]])
            .args(["--offer", &format!("{side}.offer")])
            .args(["--peer-offer", &format!("{side}.received")])
            .args(["--idle-file", &format!("idle-{side}")])
            .args(["--pause-file", &format!("pause-{side}")])
            .args(["--max-drift-ppm", "1000", "--clock-granularity-ms", "1"])
            // The quiet period before SYNCHRONIZED lasts one TTL.
            .args(["--ttl-ms", "1000"]);
        relay::Process::spawn(command)
    });
    let [mut a, mut b] = signed;
    a.line("Own PUBLIC signed offer saved.");
    b.line("Own PUBLIC signed offer saved.");
    for (from, to) in [("a", "b"), ("b", "a")] {
        let part = root.join("transfer.part");
        std::fs::copy(root.join(format!("{from}.offer")), &part).unwrap();
        std::fs::rename(part, root.join(format!("{to}.received"))).unwrap();
    }
    writeln!(a.stdin(), "{}", fingerprints[1]).unwrap();
    writeln!(b.stdin(), "{}", fingerprints[0]).unwrap();
    finish(a, b);

    // Saved peers, from the offers just exchanged.
    for (i, profile) in profiles.iter().enumerate() {
        let other = 1 - i;
        let mut command = call(&["peer", "trust", "--profile", profile]);
        command
            .args(["--name", "remote", "--room", &room])
            .args(["--side", sides[other]])
            .args(["--offer", &format!("{}.offer", sides[other])]);
        let mut trust = relay::Process::spawn(command);
        writeln!(trust.stdin(), "{}", fingerprints[other]).unwrap();
        let (status, _, errors) = trust.finish();
        assert!(status.success(), "{errors}");
    }

    // An approved pair from launch files, twice: the second run reopens the
    // admission state that the first one created.
    let files = [0, 1].map(|i| {
        let side = sides[i];
        let path = root.join(format!("launch-{side}.json"));
        let data = serde_json::json!({
            "version": 1, "relay": address, "relay_ca": "relay.pem", "approved_pair": true,
            "identity_profile": profiles[i], "peer_name": "remote",
            "idle_file": format!("idle-{side}"), "pause_file": format!("pause-{side}"),
            "max_drift_ppm": 1000, "clock_granularity_ms": 1, "ttl_ms": 1000,
        });
        std::fs::write(&path, data.to_string()).unwrap();
        private::protect(&path);
        path
    });
    for _ in 0..2 {
        let [a, b] = files.clone().map(|path| {
            let mut command = call(&["pilot", "--replace-clipboard", "--config"]);
            command.arg(path);
            relay::Process::spawn(command)
        });
        finish(a, b);
    }

    // The client refuses to run without the session gate.
    for path in &files {
        let refused = call(&["client", "run", "--replace-clipboard", "--config"])
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(2));
        let errors = String::from_utf8(refused.stderr).unwrap();
        assert!(errors.contains("needs --windows-session-idle"), "{errors}");
    }
    // Only a member without a clipboard gets past it. The marker ends both runs right after that.
    std::fs::write(root.join("paused"), []).unwrap();
    for (clipboard, passes) in [("--no-clipboard", true), ("--replace-clipboard", false)] {
        let run = call(&["client", "run", "--group", clipboard, "--relay", &address])
            .args(["--identity-profile", &profiles[0]])
            .args(["--pause-file", "paused"])
            .args(["--max-drift-ppm", "1000", "--clock-granularity-ms", "1"])
            .output()
            .unwrap();
        let [said, errors] = [run.stdout, run.stderr].map(|s| String::from_utf8(s).unwrap());
        assert_eq!(run.status.success(), passes, "{errors}");
        let refused = errors.contains("needs --windows-session-idle");
        assert_eq!(
            (said.contains("PAUSED: client not started"), refused),
            (passes, !passes),
            "{said} {errors}"
        );
    }
    // With it, two clients run from the same launch files. The first one takes the
    // relay and its token from what `client relay set` saved.
    let token_file = root.join("token");
    std::fs::write(&token_file, format!("{token}\r\n")).unwrap();
    private::protect(&token_file);
    let saved = call(&["client", "relay", "set", "--profile", &profiles[0]])
        .args(["--relay", &address, "--relay-ca", "relay.pem"])
        .args(["--token-file", "token"])
        .output()
        .unwrap();
    assert!(
        saved.status.success(),
        "{}",
        String::from_utf8_lossy(&saved.stderr)
    );
    let [a, b] = [0, 1].map(|i| {
        let path = &files[i];
        let mut data: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        data["windows_session_idle"] = true.into();
        let mut command = call(&["client", "run", "--replace-clipboard", "--config"]);
        if i == 0 {
            let data = data.as_object_mut().unwrap();
            data.remove("relay").unwrap();
            data.remove("relay_ca").unwrap();
            command.env_remove("OUR_CLIPBOARD_RELAY_TOKEN");
        }
        // Overwriting keeps the access list of the file.
        std::fs::write(path, data.to_string()).unwrap();
        command.arg(path);
        relay::Process::spawn(command)
    });
    let (mut a, mut b) = (a, b);
    a.line("SYNCHRONIZED:");
    b.line("SYNCHRONIZED:");
    // A client ends on its own Pause marker; the other one keeps waiting.
    for (side, client) in [("a", &mut a), ("b", &mut b)] {
        std::fs::write(root.join(format!("pause-{side}")), []).unwrap();
        let (status, _, errors) = client.finish();
        assert!(status.success(), "{errors}");
        assert!(!errors.contains("READY:"), "a clipboard was opened");
    }

    // No consent is remembered, and asking needs no lock gate.
    let shown = call(&["client", "consent", "show", "--profile", &profiles[0]])
        .output()
        .unwrap();
    assert!(shown.status.success());
    assert!(
        String::from_utf8(shown.stdout)
            .unwrap()
            .contains("not remembered")
    );
}

/// `client relay` with a token file and with a pipe. The token never appears in
/// what the commands print or in the profile directory.
#[cfg(all(windows, feature = "clipboard"))]
#[test]
#[ignore = "writes ephemeral credentials; use disposable OS stores"]
fn windows_client_relay_is_saved_shown_and_forgotten() {
    use std::{io::Write, process::Stdio};
    const ADDRESS: &str = "wss://relay.invalid/our-clipboard/v1";
    let profile = unique_profile();
    let _cleanup = Cleanup(profile.clone());
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("identities");
    let tokens = ["synthetic-file-token", "synthetic-pipe-token"].map(|name| name.repeat(2));
    let run = |arguments: &[&str], input: Option<&str>| {
        let mut child = Command::new(executable())
            .args(arguments)
            .args(["--profile", &profile])
            .current_dir(root.path())
            .env("OUR_CLIPBOARD_CONFIG_DIR", &config)
            .env_remove("OUR_CLIPBOARD_RELAY_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        if let Some(text) = input {
            stdin.write_all(text.as_bytes()).unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        for token in &tokens {
            assert!(!text.contains(token.as_str()), "a token was printed");
        }
        (output.status.code(), text)
    };
    let succeeds = |arguments: &[&str], input: Option<&str>| {
        let (code, text) = run(arguments, input);
        assert_eq!(code, Some(0), "{text}");
        text
    };
    let show = ["client", "relay", "show"];
    let forget = ["client", "relay", "forget"];
    let piped = ["client", "relay", "set", "--relay", ADDRESS];
    let from_file = [piped.as_slice(), &["--token-file", "token"]].concat();
    let nothing_saved = || {
        let text = succeeds(&show, None);
        assert!(text.contains("Relay address: not saved"), "{text}");
        assert!(text.contains("Relay token: not stored"), "{text}");
        assert!(!config.join(&profile).join("relay.json").exists());
    };
    succeeds(&["identity", "init"], None);
    nothing_saved();

    // Everyone may read this one.
    let file = root.path().join("token");
    std::fs::write(&file, format!("{}\r\n", tokens[0])).unwrap();
    private::protect(&file);
    let system = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    let granted = Command::new(system.join("icacls.exe"))
        .arg(&file)
        .args(["/grant", "*S-1-1-0:R"])
        .output()
        .unwrap();
    assert!(granted.status.success());
    let (code, text) = run(&from_file, None);
    assert_eq!(code, Some(2), "{text}");
    assert!(text.contains("token file must be a regular file"), "{text}");
    nothing_saved();

    private::protect(&file);
    for (arguments, input) in [
        (from_file.as_slice(), None),
        (piped.as_slice(), Some(format!("{}\r\n", tokens[1]))),
    ] {
        succeeds(arguments, input.as_deref());
        let text = succeeds(&show, None);
        assert!(
            text.contains(&format!("Relay address: {ADDRESS}")),
            "{text}"
        );
        assert!(
            text.contains("Relay token: stored in the system credential store"),
            "{text}"
        );
        for entry in std::fs::read_dir(config.join(&profile)).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            for token in &tokens {
                let token = token.as_bytes();
                assert!(!bytes.windows(token.len()).any(|part| part == token));
            }
        }
        succeeds(&forget, None);
        nothing_saved();
    }
    // Nothing usable arrives through an empty pipe.
    let (code, text) = run(&piped, None);
    assert_eq!(code, Some(2), "{text}");
    nothing_saved();
}

#[cfg(feature = "clipboard")]
fn preflight(executable: &std::ffi::OsStr, config: &std::path::Path) -> std::process::Output {
    Command::new(executable)
        .args(["pilot", "preflight", "--file"])
        .arg(config.join("launch.json"))
        .env("OUR_CLIPBOARD_CONFIG_DIR", config)
        .env("OUR_CLIPBOARD_RELAY_TOKEN", "a".repeat(64))
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env_remove("XDG_SESSION_TYPE")
        .output()
        .unwrap()
}
