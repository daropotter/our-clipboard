//! `client autostart run`: what the system starts at login where it neither limits the output of a
//! program nor how often it restarts one. It runs `client run`, keeps its output in a bounded log in
//! the profile directory, and starts it again only after a crash, slowly and a few times.
use super::Entry;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LOG: &str = "autostart.log";
const OLD_LOG: &str = "autostart.log.old";
const NEW_LOG: &str = "autostart.log.new";
const LOCK: &str = "autostart.lock";
/// Of each of the two log files.
const MAX_LOG: u64 = 256 * 1024;
/// The same as in the unit for systemd.
const RESTART_AFTER: Duration = Duration::from_secs(60);
const STARTS: usize = 4;
const WITHIN: Duration = Duration::from_secs(600);
const NO_LOG: &str = "The log in the profile directory could not be used safely.";

const COMMAND: [&str; 3] = ["client", "autostart", "run"];
/// The command line of an entry.
pub(super) fn arguments(entry: &Entry) -> Vec<String> {
    let mut words = vec![entry.program.clone()];
    words.extend(COMMAND.map(str::to_owned));
    words.extend(["--profile".into(), entry.profile.clone()]);
    words.extend(["--config".into(), entry.launch.clone()]);
    words
}
#[cfg(feature = "os-keyring")]
fn directory(profile: &str) -> Result<PathBuf, &'static str> {
    crate::identity::profile_directory(profile).map_err(|e| e.message())
}
#[cfg(not(feature = "os-keyring"))]
fn directory(_: &str) -> Result<PathBuf, &'static str> {
    Err("Profiles need the os-keyring feature.")
}
/// Where the user finds the output of a started client.
pub(super) fn place(profile: &str) -> String {
    match directory(profile) {
        Ok(path) => format!(
            "Output: {} and {}",
            path.join(LOG).display(),
            path.join(OLD_LOG).display()
        ),
        Err(reason) => reason.into(),
    }
}

/// Run the client of an entry until it ends. `wanted` says whether the entry still exists.
pub(super) fn run(
    profile: &str,
    launch: &str,
    wanted: impl Fn() -> bool,
) -> Result<String, &'static str> {
    #[cfg(windows)]
    // Windows has opened a console window for this process alone. It closes with this.
    // SAFETY: no pointer is involved, and nothing here uses the console.
    unsafe {
        windows_sys::Win32::System::Console::FreeConsole()
    };
    let program = std::env::current_exe().map_err(|_| super::PROGRAM)?;
    let directory = directory(profile)?;
    let _guard = lock(&directory)?;
    let mut log = Log::open(&directory, MAX_LOG)?;
    let client = |log: &mut Log| {
        // At each start, because the launch file can have changed.
        let options = super::launch_options(launch.as_ref());
        options
            .and_then(|o| super::unattended::clipboard(&o).map(drop))
            .map_err(std::io::Error::other)?;
        let mut command = Command::new(&program);
        command.args(["client", "run", "--config", launch]);
        // A console program without a console would open a window again.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(
            &mut command,
            windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
        );
        watch(log, command)
    };
    supervise(&mut log, client, |time| {
        std::thread::sleep(time);
        wanted()
    })
}
/// One at a time for a profile, so that nobody else writes to the log.
fn lock(directory: &Path) -> Result<File, &'static str> {
    let meta = directory.symlink_metadata().map_err(|_| NO_LOG)?;
    if !meta.is_dir() || !crate::private::is_private(directory, &meta) {
        return Err(NO_LOG);
    }
    let file = crate::private::open_lock(&directory.join(LOCK), true).map_err(|_| NO_LOG)?;
    file.try_lock()
        .map_err(|_| "A client which was started at login already runs with this profile.")?;
    Ok(file)
}
/// `client` runs it until it ends. `wait` sleeps and returns whether to go on after that.
fn supervise(
    log: &mut Log,
    client: impl Fn(&mut Log) -> std::io::Result<ExitStatus>,
    wait: impl Fn(Duration) -> bool,
) -> Result<String, &'static str> {
    const FAILED: &str = "The client could not be started.";
    let mut starts: Vec<Instant> = Vec::new();
    loop {
        starts.push(Instant::now());
        log.line("--- client started");
        let status = client(log).map_err(|error| {
            log.line(&format!("--- the client could not be started: {error}"));
            FAILED
        })?;
        log.line(&format!("--- client ended ({status})"));
        if !crashed(status) {
            return if status.success() {
                Ok(String::new())
            } else {
                Err("The client ended with an error; see its log.")
            };
        }
        let recent = |at: &&Instant| at.elapsed() < WITHIN;
        if starts.iter().filter(recent).count() >= STARTS {
            log.line("--- too many crashes; not started again");
            return Err(FAILED);
        }
        log.line("--- the client crashed and is started again in a minute");
        if !wait(RESTART_AFTER) {
            log.line("--- the start entry is gone; not started again");
            return Err(FAILED);
        }
    }
}
fn watch(log: &mut Log, mut client: Command) -> std::io::Result<ExitStatus> {
    let (mut output, input) = std::io::pipe()?;
    client
        .stdin(Stdio::null())
        .stdout(input.try_clone()?)
        .stderr(input);
    let mut child = client.spawn()?;
    // It holds the other end of the pipe, which has to close with the client.
    drop(client);
    let mut buffer = [0; 4096];
    loop {
        match output.read(&mut buffer) {
            Ok(0) => break,
            Ok(length) => log.write(&buffer[..length]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    child.wait()
}
/// A signal which nobody sends to end a program, an exception of Windows, or a panic. An error of the
/// client is no crash, nor is its end by Ctrl+C, logout or the Task Manager.
fn crashed(status: ExitStatus) -> bool {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return ![libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGPIPE].contains(&signal);
    }
    status
        .code()
        .is_some_and(|code| code == 101 || (cfg!(windows) && exception(code)))
}

/// An NTSTATUS of severity "error", but for STATUS_CONTROL_C_EXIT, and for the -1 with which
/// `Stop-Process` of PowerShell ends a program.
fn exception(code: i32) -> bool {
    code as u32 >= 0xC000_0000 && ![0xC000_013A, u32::MAX].contains(&(code as u32))
}

/// Two files of a limited size, the older one renamed. Each line gets the time. What cannot be
/// written is lost as a whole; the client does not wait for it.
struct Log {
    directory: PathBuf,
    file: File,
    size: u64,
    limit: u64,
    at_start: bool,
    /// The last part could not be written.
    lost: bool,
}
impl Log {
    fn open(directory: &Path, limit: u64) -> Result<Self, &'static str> {
        let path = directory.join(LOG);
        if path.symlink_metadata().is_ok_and(|meta| !meta.is_file()) {
            return Err(NO_LOG);
        }
        let mut file = crate::private::open_lock(&path, true).map_err(|_| NO_LOG)?;
        let size = file.seek(SeekFrom::End(0)).map_err(|_| NO_LOG)?;
        // The last line may have been cut off. Reading its end leaves the position at the end.
        let mut last = *b"\n";
        if size > 0 {
            file.seek(SeekFrom::End(-1))
                .and_then(|_| file.read_exact(&mut last))
                .map_err(|_| NO_LOG)?;
        }
        Ok(Self {
            directory: directory.into(),
            file,
            size,
            limit,
            at_start: last == *b"\n",
            lost: false,
        })
    }
    fn line(&mut self, text: &str) {
        if !self.at_start {
            self.write(b"\n");
        }
        self.write(format!("{text}\n").as_bytes());
    }
    fn write(&mut self, bytes: &[u8]) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            if self.size + (1 + STAMP + part.len()) as u64 > self.limit {
                self.turn(crate::private::create_new);
            }
            let mut entry = Vec::with_capacity(1 + STAMP + part.len());
            // What comes after a gap does not belong to the line before it.
            if self.lost && !self.at_start {
                entry.push(b'\n');
            }
            if self.lost || self.at_start {
                entry.extend(format!("{} ", timestamp(SystemTime::now())).bytes());
            }
            entry.extend(part);
            self.lost = self.file.write_all(&entry).is_err();
            if self.lost {
                // A part of it may be there.
                let _ = self.file.set_len(self.size);
                let _ = self.file.seek(SeekFrom::Start(self.size));
            } else {
                self.size += entry.len() as u64;
                self.at_start = part.ends_with(b"\n");
            }
        }
    }
    /// Begin a new file. If that fails, the present one starts over, and the older one stays.
    fn turn(&mut self, create: impl Fn(&Path) -> std::io::Result<File>) {
        let [path, old, new] = [LOG, OLD_LOG, NEW_LOG].map(|name| self.directory.join(name));
        // One which an earlier attempt has left.
        let _ = std::fs::remove_file(&new);
        let fresh = create(&new).and_then(|file| {
            std::fs::rename(&path, &old)?;
            std::fs::rename(&new, &path).inspect_err(|_| {
                let _ = std::fs::rename(&old, &path);
            })?;
            Ok(file)
        });
        match fresh {
            Ok(file) => self.file = file,
            Err(_) => {
                let _ = self.file.set_len(0).and_then(|()| self.file.rewind());
            }
        }
        self.size = 0;
        self.at_start = true;
    }
}
/// The length of [`timestamp`] and a space.
const STAMP: usize = 21;
/// UTC, as `2026-12-26T13:30:03Z`.
fn timestamp(at: SystemTime) -> String {
    let seconds = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Years begin in March here, so that the leap day is the last one of its year.
    let shifted = days + 719_468;
    let (era, day) = (shifted / 146_097, shifted % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let (day, month) = (day - (153 * month + 2) / 5 + 1, (month + 2) % 12 + 1);
    let year = era * 400 + year + u64::from(month <= 2);
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests;
