//! `client autostart`: let the system start `client run` when this user logs in. Only explicit
//! commands write or remove anything, only for this user and never with more rights.
// Each system uses its own part; the tests check the content for all of them everywhere.
#[cfg(any(target_os = "macos", windows, test))]
#[cfg_attr(not(any(target_os = "macos", windows)), allow(dead_code))]
mod background;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod launchd;
#[cfg(any(windows, test))]
#[cfg_attr(not(windows), allow(dead_code))]
mod run_key;
#[cfg(any(unix, test))]
#[cfg_attr(not(unix), allow(dead_code))]
mod sealed;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod systemd;
#[cfg(any(target_os = "linux", all(unix, test)))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod units;
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod wait;

use super::{Saved, session_options, stored, value, without_clipboard};
use crate::transport::pilot::{host::launch_options, unattended};
#[cfg(target_os = "macos")]
use launchd as platform;
#[cfg(windows)]
use run_key as platform;
use std::path::{Path, PathBuf};
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
use unavailable as platform;
#[cfg(target_os = "linux")]
use units as platform;

const HELP: &str = "Usage: our-clipboard client autostart enable --config FILE\n       our-clipboard client autostart status [--profile PROFILE]\n       our-clipboard client autostart disable [--profile PROFILE]\n\nenable lets the system start `client run --config FILE` whenever this user logs in. It first checks that the client could run with nobody there: a stored relay token (client relay set), a remembered clipboard consent (client consent grant) and the session idle option of this system in the launch file. It prints what it writes, and starts nothing now. disable removes that again and leaves a running client alone; client stop ends it. Neither touches anything which this program did not write itself. See docs/CLIENT.md.";
const NO_CONSENT: &str = "No clipboard consent is remembered for this profile, and at login nobody gives it. Run `client consent grant` first.";
const OTHER_DIRECTORY: &str = "OUR_CLIPBOARD_CONFIG_DIR is set here, but would not be at login, so the client would look for its profile elsewhere. Unset it first.";
const PROGRAM: &str = "The path of this program could not be determined.";
const NOT_LOCAL: &str =
    "On Windows the program and the launch file have to be on a drive of this computer.";
const TEMPORARY: &str = "is in a temporary directory and may be gone at the next login. Move it to a permanent place first.";

/// What is started at login, with absolute paths.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    profile: String,
    /// The launch file says so, so it needs no desktop session.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    without_clipboard: bool,
    program: String,
    launch: String,
}
/// What was found for a profile.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum State {
    Absent,
    /// Something is there which this program did not write, or which was changed since.
    Foreign,
    /// Written here, but the system does not start it.
    Off(Started),
    On(Started),
}
/// The program and the launch file which an entry names.
type Started = (String, String);

pub(super) fn run(args: &[&str]) -> Result<String, &'static str> {
    const USAGE: &str = "Use client autostart enable --config FILE, or status or disable with an optional --profile PROFILE; see client autostart --help.";
    let profile = |rest: &[&str]| match rest {
        [] => Ok("default".to_owned()),
        ["--profile", profile] => checked(profile),
        _ => Err(USAGE),
    };
    match args {
        ["--help" | "-h"] | [_, "--help" | "-h"] => Ok(HELP.into()),
        ["enable", "--config", file] => enable(Path::new(file)),
        ["status", rest @ ..] => {
            let profile = profile(rest)?;
            Ok(describe(&profile, &platform::state(&profile)?))
        }
        // Not for people: the command of an entry.
        #[cfg(any(target_os = "macos", windows))]
        ["run", "--profile", profile, "--config", file] => {
            let profile = checked(profile)?;
            background::run(&profile, file, || {
                matches!(platform::state(&profile), Ok(State::On(_)))
            })
        }
        ["disable", rest @ ..] => platform::disable(&profile(rest)?),
        #[cfg(target_os = "linux")]
        ["start", "--config", file] => wait::run(file),
        _ => Err(USAGE),
    }
}
/// A profile name which is safe in the name of an entry.
fn checked(profile: &str) -> Result<String, &'static str> {
    #[cfg(feature = "os-keyring")]
    {
        let valid = crate::identity::validate_profile(profile);
        valid.map_err(|e| e.message())?;
        Ok(profile.to_owned())
    }
    #[cfg(not(feature = "os-keyring"))]
    {
        let _ = profile;
        Err("Profiles need the os-keyring feature.")
    }
}
fn enable(file: &Path) -> Result<String, &'static str> {
    #[cfg(unix)]
    if rustix::process::geteuid().is_root() {
        return Err("Run this as the user who logs in, never as an administrator.");
    }
    let options = run_options(file)?;
    let paused = unattended::settings(&options)?;
    if std::env::var_os("OUR_CLIPBOARD_CONFIG_DIR").is_some() {
        return Err(OTHER_DIRECTORY);
    }
    let program = std::env::current_exe().map_err(|_| PROGRAM)?;
    let entry = Entry {
        profile: value(&options, "--identity-profile")
            .unwrap_or_default()
            .into(),
        without_clipboard: without_clipboard(&options),
        program: permanent(&program)?,
        launch: permanent(file)?,
    };
    if build_directory(Path::new(&entry.program)) {
        eprintln!(
            "WARNING: this program is in a build directory. Once that is cleaned or moved, nothing starts at login. Better install it elsewhere and run enable from there."
        );
    }
    platform::ready(&entry)?;
    unattended::credentials(&options)?;
    let mut done = platform::enable(&entry)?;
    if paused {
        done.push_str("\nNOTE: the Pause marker of this launch file exists. A client which starts ends at once until you remove it.");
    }
    Ok(done)
}
/// The options which `client run --config FILE` would run with, or what it would ask for.
fn run_options(file: &Path) -> Result<Vec<String>, &'static str> {
    let options = launch_options(file)?;
    let consent = value(&options, "--identity-profile")
        .is_some_and(|profile| stored::Profile.consent(profile));
    if !without_clipboard(&options) && !consent {
        return Err(NO_CONSENT);
    }
    let file = file.to_str().ok_or("The launch path must be UTF-8.")?;
    session_options(&["--config", file], &stored::Profile).map(|(options, _)| options)
}
/// The resolved path of a file which is still there at the next login.
fn permanent(path: &Path) -> Result<String, &'static str> {
    let path = path
        .canonicalize()
        .ok()
        .filter(|path| path.is_file())
        .ok_or(PROGRAM)?;
    let temporary = [std::env::temp_dir()]
        .into_iter()
        .chain(["/tmp", "/var/tmp", "/dev/shm", "/run"].map(PathBuf::from));
    if within(&path, temporary) {
        eprintln!("{}", path.display());
        return Err(TEMPORARY);
    }
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| "Paths which are not UTF-8 cannot be written to a start entry.")?;
    if cfg!(windows) {
        return plain(&path).ok_or(NOT_LOCAL);
    }
    Ok(path)
}
/// The usual form of a resolved Windows path, which begins with `\\?\`. Only for a path on a drive: another
/// computer may not be there at login.
fn plain(resolved: &str) -> Option<String> {
    let path = resolved.strip_prefix(r"\\?\")?;
    on_drive(path).then(|| path.into())
}
fn on_drive(path: &str) -> bool {
    matches!(path.as_bytes(), [letter, b':', b'\\', ..] if letter.is_ascii_alphabetic())
}
fn within(path: &Path, mut directories: impl Iterator<Item = PathBuf>) -> bool {
    directories.any(|directory| {
        let directory = directory.canonicalize().unwrap_or(directory);
        path.starts_with(directory)
    })
}
/// Cargo marks the directory which it builds in as a cache.
fn build_directory(program: &Path) -> bool {
    let mut above = program.ancestors().skip(1);
    above.any(|directory| directory.join("CACHEDIR.TAG").exists())
}
fn describe(profile: &str, state: &State) -> String {
    let started = match state {
        State::Absent => "no",
        State::Foreign => {
            "unknown; this program did not write what is there, or it was changed since"
        }
        State::Off(_) => "no, although the entry exists; run enable again, or disable to remove it",
        State::On(_) => "yes",
    };
    let mut text = format!("Profile: {profile}\nStarts at login: {started}");
    if let State::On((program, launch)) | State::Off((program, launch)) = state {
        let missing = if Path::new(program).is_file() {
            ""
        } else {
            " (MISSING; run enable again from where the program is now)"
        };
        text.push_str(&format!(
            "\nProgram: {program}{missing}\nLaunch file: {launch}"
        ));
        let usable = run_options(Path::new(launch)).and_then(|o| unattended::settings(&o));
        match usable {
            Ok(false) => {}
            Ok(true) => text.push_str(
                "\nNOTE: its Pause marker exists, so a client which starts ends at once.",
            ),
            Err(reason) => text.push_str(&format!("\nThe client could not start: {reason}")),
        }
    }
    text.push_str(&format!("\n{}", platform::place(profile)));
    text
}

/// Systems for which nothing has been built yet.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unavailable {
    use super::{Entry, State};
    const REFUSED: &str = "Starting at login is available on Linux, macOS and Windows.";
    pub fn ready(_: &Entry) -> Result<(), &'static str> {
        Err(REFUSED)
    }
    pub fn enable(_: &Entry) -> Result<String, &'static str> {
        Err(REFUSED)
    }
    pub fn disable(_: &str) -> Result<String, &'static str> {
        Err(REFUSED)
    }
    pub fn state(_: &str) -> Result<State, &'static str> {
        Err(REFUSED)
    }
    pub fn place(_: &str) -> String {
        String::new()
    }
}

#[cfg(test)]
mod tests;
