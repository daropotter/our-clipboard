//! Independent GNOME selection owner through Mutter's remote-desktop clipboard.
//!
//! GNOME has no data-control protocol, and an ordinary Wayland client needs input
//! focus to copy. This interface lets a separate process own the selection.
use super::Mode;
use std::collections::HashMap;
use zbus::{
    blocking::{Connection, Proxy},
    zvariant::{OwnedFd, OwnedObjectPath, Value},
};

const DEST: &str = "org.gnome.Mutter.RemoteDesktop";

/// `None` when the session under test is not GNOME Shell.
pub fn shell_pid() -> Option<String> {
    if std::env::var_os("XDG_CURRENT_DESKTOP")? != "GNOME" {
        return None;
    }
    let connection = Connection::session().unwrap();
    let bus = Proxy::new(
        &connection,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .unwrap();
    let pid: u32 = bus
        .call("GetConnectionUnixProcessID", &("org.gnome.Shell",))
        .unwrap();
    Some(pid.to_string())
}

pub fn serve(mode: Mode, bytes: usize) {
    let connection = Connection::session().unwrap();
    let manager = Proxy::new(&connection, DEST, "/org/gnome/Mutter/RemoteDesktop", DEST).unwrap();
    let path: OwnedObjectPath = manager.call("CreateSession", &()).unwrap();
    let session = Proxy::new(
        &connection,
        DEST,
        path,
        "org.gnome.Mutter.RemoteDesktop.Session",
    )
    .unwrap();
    let transfers = session.receive_signal("SelectionTransfer").unwrap();
    session.call::<_, _, ()>("Start", &()).unwrap();
    let options = HashMap::from([("mime-types", Value::from(vec!["text/plain;charset=utf-8"]))]);
    session
        .call::<_, _, ()>("EnableClipboard", &(options,))
        .unwrap();
    super::ready();
    for message in transfers {
        let (_, serial): (String, u32) = message.body().deserialize().unwrap();
        if mode == Mode::Silent {
            continue;
        }
        let fd: OwnedFd = session.call("SelectionWrite", &(serial,)).unwrap();
        super::wayland::send(fd.into(), mode, bytes);
        if mode != Mode::StallMidTransfer {
            // The pipe carries the outcome; Mutter only uses this call for bookkeeping.
            session
                .call::<_, _, ()>("SelectionWriteDone", &(serial, true))
                .unwrap();
        }
    }
}
