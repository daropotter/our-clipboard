//! The content of a unit of the systemd user manager.
use super::{Entry, Started, sealed};

/// The desktop session has set up its environment, display included, and ends with this target.
pub(super) const DESKTOP: &str = "graphical-session.target";
/// The user manager itself, which needs no desktop.
pub(super) const MANAGER: &str = "default.target";

const RUN: &str = "client run";
/// The same after waiting for the clipboard of the desktop.
const START: &str = "client autostart start";

pub(super) fn target(entry: &Entry) -> &'static str {
    if entry.without_clipboard {
        MANAGER
    } else {
        DESKTOP
    }
}
/// The content of a unit. Only crashes are followed by another start, and only by a few: a client
/// which ends by itself, with exit code 0 or 2, was stopped or could not run.
pub(super) fn content(entry: &Entry) -> Result<String, &'static str> {
    // systemd takes these in no form for a program, but for its arguments.
    if entry.program.contains(['"', '\'', '\\']) {
        return Err(
            "systemd cannot start a program whose path has quotes or backslashes. Move it first.",
        );
    }
    if [&entry.program, &entry.launch]
        .iter()
        .any(|p| p.contains(char::is_control))
    {
        return Err("Paths with control characters cannot be written to a unit.");
    }
    let (seal, profile, target) = (sealed::SEAL, &entry.profile, target(entry));
    let (program, launch) = (quoted(&entry.program), quoted(&entry.launch));
    let (session, command) = if entry.without_clipboard {
        (String::new(), RUN)
    } else {
        (format!("PartOf={target}\nAfter={target}\n"), START)
    };
    // `:` turns off the variables in the command, and no core dump may put text on the disk.
    Ok(sealed::seal(&format!(
        "# {seal}\n\
         # `client autostart disable --profile {profile}` removes this file. It leaves a changed one alone.\n\
         [Unit]\n\
         Description=Our Clipboard client, profile {profile}\n\
         {session}\
         StartLimitIntervalSec=600\n\
         StartLimitBurst=4\n\
         \n\
         [Service]\n\
         Type=exec\n\
         ExecStart=:{program} {command} --config {launch}\n\
         Restart=on-abnormal\n\
         RestartForceExitStatus=101\n\
         RestartSec=60\n\
         LimitCORE=0\n\
         UMask=0077\n\
         \n\
         [Install]\n\
         WantedBy={target}\n"
    )))
}
fn quoted(path: &str) -> String {
    let escaped = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}
/// The two paths in the content of a unit of ours.
pub(super) fn started(content: &str) -> Option<Started> {
    let line = content
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart=:\""))?;
    let (program, launch) = [START, RUN]
        .iter()
        .find_map(|command| line.split_once(&format!("\" {command} --config \"")))?;
    let plain = |text: &str| {
        text.replace("%%", "%")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    };
    Some((plain(program), plain(launch.strip_suffix('"')?)))
}

#[cfg(test)]
mod tests;
