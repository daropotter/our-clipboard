//! `client autostart` of the real program, with a home and a configuration of its own. None of this gets as
//! far as a credential store, a clipboard or a start entry of the system.
#![cfg(all(feature = "clipboard", feature = "os-keyring"))]
use std::{fs, path::Path, process::Command};

#[path = "support/private.rs"]
mod private;

#[cfg(target_os = "macos")]
const GATE: &str = r#","macos_session_idle":true"#;
#[cfg(windows)]
const GATE: &str = r#","windows_session_idle":true"#;

struct Home(tempfile::TempDir);
impl Home {
    fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let profile = home.path().join("config/work");
        fs::create_dir_all(&profile).unwrap();
        private::protect(&profile);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(home)
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
    fn launch(&self, extra: &str) -> String {
        let path = self.path().join("client.json");
        let settings = format!(
            r#"{{"version":1,"relay":"wss://relay.invalid/our-clipboard/v1","group":true,"identity_profile":"work","max_drift_ppm":1000,"clock_granularity_ms":1{extra}}}"#
        );
        fs::write(&path, settings).unwrap();
        private::protect(&path);
        path.to_str().unwrap().into()
    }
    fn autostart(&self, args: &[&str]) -> (Option<i32>, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_our-clipboard"));
        self.output(command.args(["client", "autostart"]).args(args))
    }
    /// Exit code and output.
    fn output(&self, command: &mut Command) -> (Option<i32>, String) {
        let output = command
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join("xdg"))
            .env("OUR_CLIPBOARD_CONFIG_DIR", self.path().join("config"))
            .env_remove("OUR_CLIPBOARD_RELAY_TOKEN")
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(text).unwrap())
    }
    fn entries(&self) -> bool {
        self.path().join("Library").exists() || self.path().join("xdg").exists()
    }
}
#[test]
fn nothing_is_written_for_a_client_which_could_not_run_alone() {
    let home = Home::new();
    let (code, text) = home.autostart(&["enable", "--config", &home.launch("")]);
    assert_eq!(code, Some(2));
    // As root, which some containers are, it goes no further.
    if !text.contains("administrator") {
        assert!(text.contains("at login nobody gives it"), "{text}");
        let launch = home.launch(r#","no_clipboard":true"#);
        let (code, text) = home.autostart(&["enable", "--config", &launch]);
        assert_eq!(code, Some(2));
        assert!(text.contains("OUR_CLIPBOARD_CONFIG_DIR"), "{text}");
    }
    #[cfg(unix)]
    {
        let (code, text) = home.autostart(&["status", "--profile", "work"]);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("Starts at login: no\n"), "{text}");
        let (code, text) = home.autostart(&["disable", "--profile", "work"]);
        assert!(code == Some(0) && text.starts_with("Nothing"), "{text}");
    }
    assert!(!home.entries());
}
/// What launchd or Windows starts: the reason has to be in the log, because nobody sees the output.
#[test]
#[cfg(any(target_os = "macos", windows))]
fn a_start_which_fails_leaves_its_reason_in_the_log() {
    let home = Home::new();
    let log = home.path().join("config/work/autostart.log");
    // The gate can be gone since `enable`, and `client run` itself does not ask for it on macOS.
    let launch = home.launch("");
    let run = || {
        // Windows gets the whole command as one text, as it is under the Run key.
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let odd = home.path().join("a & b ^ 'c' $x (1) żółć");
            fs::create_dir_all(&odd).unwrap();
            let program = odd.join("our-clipboard.exe");
            fs::copy(env!("CARGO_BIN_EXE_our-clipboard"), &program).unwrap();
            let rest = format!("client autostart run --profile work --config \"{launch}\"");
            home.output(Command::new(program).raw_arg(rest))
        }
        #[cfg(not(windows))]
        home.autostart(&["run", "--profile", "work", "--config", &launch])
    };
    assert_eq!(run().0, Some(2));
    let text = fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("has to stay Idle while the screen is locked"),
        "{text}"
    );
    assert!(!text.contains("--- client ended"), "{text}");
    fs::remove_file(&log).unwrap();

    home.launch(GATE);
    let (code, text) = run();
    assert_eq!(code, Some(2), "{text}");
    let text = fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 3, "{text}");
    assert!(text.contains("may be left out only after `client consent grant`"));
    assert!(text.contains("--- client ended (exit "), "{text}");
    #[cfg(unix)]
    {
        let (_, text) = home.autostart(&["status", "--profile", "work"]);
        let output = format!("Output: {0} and {0}.old\n", log.display());
        assert!(text.contains(&output), "{text}");
    }
}
