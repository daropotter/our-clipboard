//! Linux: the unit of a profile in the directory of the systemd user manager, linked to the target
//! which starts it.
use super::{
    Entry, State, sealed,
    systemd::{DESKTOP, MANAGER, content, started, target},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const NO_DESKTOP: &str = "The systemd user manager does not report a running desktop session (graphical-session.target), so it could not start the client with one. Run this in a terminal of your desktop session. GNOME and KDE Plasma have that target; some other desktops do not, and this command does not support them.";
const NO_MANAGER: &str =
    "No systemd user manager answers for this user, so nothing could start the client.";

/// `systemctl --user` with these arguments: whether it succeeded, or None if it could not run.
type Systemctl<'a> = &'a dyn Fn(&[&str]) -> Option<bool>;
fn systemctl(args: &[&str]) -> Option<bool> {
    let mut command = Command::new("systemctl");
    command.arg("--user").args(args).stdin(Stdio::null());
    let status = command.stdout(Stdio::null()).stderr(Stdio::null()).status();
    status.ok().map(|status| status.success())
}

fn unit(profile: &str) -> String {
    format!("our-clipboard-client-{profile}.service")
}
/// The unit files of this user.
struct Units<'a> {
    directory: PathBuf,
    systemctl: Systemctl<'a>,
}
impl Units<'_> {
    fn of_this_user() -> Result<Self, &'static str> {
        let base = directories::BaseDirs::new().ok_or("No home directory was found.")?;
        Ok(Self {
            directory: base.config_dir().join("systemd/user"),
            systemctl: &systemctl,
        })
    }
    fn file(&self, profile: &str) -> PathBuf {
        self.directory.join(unit(profile))
    }
    /// What `systemctl enable` would create for `WantedBy=`.
    fn link(&self, target: &str, profile: &str) -> PathBuf {
        let wants = self.directory.join(format!("{target}.wants"));
        wants.join(unit(profile))
    }
    fn linked(&self, link: &Path, profile: &str) -> bool {
        fs::read_link(link)
            .is_ok_and(|to| to == self.file(profile) || to == Path::new("..").join(unit(profile)))
    }
    /// A link of this name which is not ours. systemd would start the unit by it all the same.
    fn foreign_link(&self, profile: &str) -> Option<PathBuf> {
        [DESKTOP, MANAGER]
            .map(|target| self.link(target, profile))
            .into_iter()
            .find(|link| !self.linked(link, profile) && link.symlink_metadata().is_ok())
    }
    fn only_our_links(&self, profile: &str) -> Result<(), &'static str> {
        let Some(link) = self.foreign_link(profile) else {
            return Ok(());
        };
        eprintln!("{}", link.display());
        Err(sealed::FOREIGN)
    }
    fn unlink(&self, profile: &str) -> Result<bool, &'static str> {
        let mut found = false;
        for target in [DESKTOP, MANAGER] {
            let link = self.link(target, profile);
            if self.linked(&link, profile) {
                fs::remove_file(&link).map_err(|_| "The link to the unit could not be removed.")?;
                found = true;
            }
        }
        Ok(found)
    }
    fn state(&self, profile: &str) -> Result<State, &'static str> {
        if self.foreign_link(profile).is_some() {
            return Ok(State::Foreign);
        }
        let content = match sealed::find(&self.file(profile))? {
            sealed::Found::Nothing => return Ok(State::Absent),
            sealed::Found::Foreign => return Ok(State::Foreign),
            sealed::Found::Ours(content) => content,
        };
        let Some(started) = started(&content) else {
            return Ok(State::Foreign);
        };
        let wanted = content.lines().find_map(|l| l.strip_prefix("WantedBy="));
        Ok(match wanted {
            Some(target) if self.linked(&self.link(target, profile), profile) => State::On(started),
            _ => State::Off(started),
        })
    }
    fn enable(&self, entry: &Entry) -> Result<String, &'static str> {
        let (content, profile) = (content(entry)?, &entry.profile);
        let (file, link) = (self.file(profile), self.link(target(entry), profile));
        sealed::directory(&self.directory)?;
        sealed::directory(link.parent().unwrap_or(&self.directory))?;
        // One for the other target would start the unit as well.
        self.only_our_links(profile)?;
        sealed::write(&file, &content)?;
        // One which an earlier launch file needed, for the other target, goes away.
        self.unlink(profile)?;
        let linked = std::os::unix::fs::symlink(&file, &link).is_ok();
        // The manager may look elsewhere, for example with another XDG_CONFIG_HOME.
        if !linked
            || (self.systemctl)(&["daemon-reload"]) != Some(true)
            || (self.systemctl)(&["is-enabled", &unit(profile)]) != Some(true)
        {
            self.disable(profile)?;
            return Err(
                "The systemd user manager did not take the unit, so nothing starts at login. The unit was removed again, or stays without its link while a client runs.",
            );
        }
        let (file, link) = (file.display(), link.display());
        let when = if entry.without_clipboard {
            "with the first login of this user, or at boot after `loginctl enable-linger`"
        } else {
            "at the next login"
        };
        Ok(format!(
            "The client of profile {profile} starts {when}; nothing was started now.\nWritten to {file}:\n\n{content}\nLinked from {link}\n{}\nRemove both with: our-clipboard client autostart disable --profile {profile}",
            place(profile)
        ))
    }
    fn disable(&self, profile: &str) -> Result<String, &'static str> {
        self.only_our_links(profile)?;
        let file = self.file(profile);
        // Without its file systemd forgets that a running unit ends with the desktop session, and the
        // client would go on into the next one. Without the link nothing starts it again.
        let stays = (self.systemctl)(&["is-active", &unit(profile)]) == Some(true)
            && matches!(sealed::find(&file)?, sealed::Found::Ours(_));
        let removed = !stays && sealed::remove(&file)?;
        let link = self.unlink(profile)?;
        if !stays && !removed && !link {
            return Ok(format!(
                "Nothing started a client of profile {profile} at login."
            ));
        }
        // Without a manager there is nothing which could still know the unit.
        let _ = (self.systemctl)(&["daemon-reload"]);
        let mut text = format!(
            "The client of profile {profile} does not start at login any more. One which runs goes on until `our-clipboard client stop --profile {profile}` or the end of the session."
        );
        if stays {
            text.push_str(&format!(
                "\nOne runs now, and systemd needs {} to end it with the session. The file starts nothing at login. To remove it, run this again once the client has ended.",
                file.display()
            ));
        }
        Ok(text)
    }
    fn ready(&self, entry: &Entry) -> Result<(), &'static str> {
        content(entry)?;
        match (self.systemctl)(&["is-active", target(entry)]) {
            Some(true) => Ok(()),
            _ if entry.without_clipboard => Err(NO_MANAGER),
            _ => Err(NO_DESKTOP),
        }
    }
}
/// Whether the manager runs and would start the entry, before anything is written.
pub(super) fn ready(entry: &Entry) -> Result<(), &'static str> {
    Units::of_this_user()?.ready(entry)
}
pub(super) fn enable(entry: &Entry) -> Result<String, &'static str> {
    Units::of_this_user()?.enable(entry)
}
pub(super) fn disable(profile: &str) -> Result<String, &'static str> {
    Units::of_this_user()?.disable(profile)
}
pub(super) fn state(profile: &str) -> Result<State, &'static str> {
    Units::of_this_user()?.state(profile)
}
/// Where the user finds the output of a started client.
pub(super) fn place(profile: &str) -> String {
    format!("Output: journalctl --user -u {}", unit(profile))
}

#[cfg(test)]
mod tests;
