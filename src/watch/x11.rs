use std::os::fd::{AsFd, BorrowedFd};
use x11rb::{
    connection::Connection,
    protocol::{
        Event,
        xfixes::{ConnectionExt as _, SelectionEventMask},
        xproto::{Atom, ConnectionExt as _, Window},
    },
    rust_connection::RustConnection,
};

pub struct Watcher {
    connection: RustConnection,
    clipboard: Atom,
    /// Selection owner named by the last notification.
    owner: Window,
}

impl Watcher {
    pub fn new() -> Result<Self, &'static str> {
        Self::connect().map_err(
            |_| "X11 clipboard notifications unavailable. Check DISPLAY and XFixes support.",
        )
    }

    fn connect() -> Result<Self, Box<dyn std::error::Error>> {
        let (connection, screen) = x11rb::connect(None)?;
        connection.xfixes_query_version(5, 0)?.reply()?;
        let clipboard = connection.intern_atom(false, b"CLIPBOARD")?.reply()?.atom;
        let root = connection.setup().roots[screen].root;
        connection
            .xfixes_select_selection_input(
                root,
                clipboard,
                SelectionEventMask::SET_SELECTION_OWNER
                    | SelectionEventMask::SELECTION_WINDOW_DESTROY
                    | SelectionEventMask::SELECTION_CLIENT_CLOSE,
            )?
            .check()?;
        // A checked request synchronizes subscription before the CLI announces readiness.
        Ok(Self {
            connection,
            clipboard,
            owner: x11rb::NONE,
        })
    }

    /// Readable when the server has sent something which [`Self::changed`] has not taken.
    pub fn signal(&self) -> BorrowedFd<'_> {
        self.connection.stream().as_fd()
    }

    pub fn changed(&mut self) -> Result<bool, &'static str> {
        while let Some(event) = self
            .connection
            .poll_for_event()
            .map_err(|_| "X11 clipboard notification connection failed.")?
        {
            match event {
                Event::XfixesSelectionNotify(event) => {
                    self.owner = event.owner;
                    return Ok(true);
                }
                Event::Error(_) => return Err("X11 clipboard notification request failed."),
                _ => {}
            }
        }
        Ok(false)
    }

    /// Whether the selection has another owner than the last notification named.
    /// The server sends one notification for each change, so another one follows.
    pub fn superseded(&self) -> Result<bool, &'static str> {
        const FAILED: &str = "X11 clipboard owner query failed.";
        let current = self
            .connection
            .get_selection_owner(self.clipboard)
            .map_err(|_| FAILED)?
            .reply()
            .map_err(|_| FAILED)?
            .owner;
        Ok(current != self.owner)
    }
}
