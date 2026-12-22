//! ICCCM selection owner with whole-property, INCR and stalled transfers.
use super::Mode;
use x11rb::{
    connection::Connection,
    protocol::{
        Event,
        xproto::{
            Atom, AtomEnum, ChangeWindowAttributesAux, ConnectionExt as _, CreateWindowAux,
            EventMask, PropMode, Property, SELECTION_NOTIFY_EVENT, SelectionNotifyEvent,
            WindowClass,
        },
    },
    wrapper::ConnectionExt as _,
};

const SEGMENT: usize = 256 * 1024;
/// Appending copies the property in the server, so use few large requests.
const APPEND: usize = 8 * 1024 * 1024;

pub fn serve(mode: Mode, bytes: usize) {
    let (conn, screen) = x11rb::connect(None).unwrap();
    let atom = |name: &[u8]| conn.intern_atom(false, name).unwrap().reply().unwrap().atom;
    let (clipboard, targets, utf8, incr) = (
        atom(b"CLIPBOARD"),
        atom(b"TARGETS"),
        atom(b"UTF8_STRING"),
        atom(b"INCR"),
    );
    let window = conn.generate_id().unwrap();
    conn.create_window(
        0,
        window,
        conn.setup().roots[screen].root,
        0,
        0,
        1,
        1,
        0,
        WindowClass::INPUT_ONLY,
        0,
        &CreateWindowAux::new(),
    )
    .unwrap();
    conn.set_selection_owner(window, clipboard, x11rb::CURRENT_TIME)
        .unwrap()
        .check()
        .unwrap();
    super::ready();

    let data = vec![b'x'; APPEND];
    // Requestor window, property, bytes left and segments sent.
    let mut transfer: Option<(u32, Atom, usize, usize)> = None;
    loop {
        // Request errors only mean that a reader stopped early and closed its window.
        match conn.wait_for_event().unwrap() {
            Event::SelectionRequest(request) => {
                let mut property = request.property;
                if request.target == targets {
                    conn.change_property32(
                        PropMode::REPLACE,
                        request.requestor,
                        property,
                        AtomEnum::ATOM,
                        &[targets, utf8],
                    )
                    .unwrap();
                } else if mode == Mode::Silent {
                    continue;
                } else if request.target != utf8 {
                    property = x11rb::NONE;
                } else if let Some(content) = mode.fixed() {
                    conn.change_property8(
                        PropMode::REPLACE,
                        request.requestor,
                        property,
                        utf8,
                        content,
                    )
                    .unwrap();
                } else if mode == Mode::Whole {
                    let mut left = bytes;
                    while left > 0 {
                        let count = left.min(APPEND);
                        conn.change_property8(
                            PropMode::APPEND,
                            request.requestor,
                            property,
                            utf8,
                            &data[..count],
                        )
                        .unwrap();
                        left -= count;
                    }
                } else {
                    conn.change_window_attributes(
                        request.requestor,
                        &ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
                    )
                    .unwrap();
                    // ICCCM: the size is only a lower bound, so understate it.
                    conn.change_property32(
                        PropMode::REPLACE,
                        request.requestor,
                        property,
                        incr,
                        &[1],
                    )
                    .unwrap();
                    transfer = Some((request.requestor, property, bytes, 0));
                }
                conn.send_event(
                    false,
                    request.requestor,
                    EventMask::NO_EVENT,
                    SelectionNotifyEvent {
                        response_type: SELECTION_NOTIFY_EVENT,
                        sequence: 0,
                        time: request.time,
                        requestor: request.requestor,
                        selection: request.selection,
                        target: request.target,
                        property,
                    },
                )
                .unwrap();
                conn.flush().unwrap();
            }
            Event::PropertyNotify(event) if event.state == Property::DELETE => {
                let Some((requestor, property, left, sent)) = transfer else {
                    continue;
                };
                if (event.window, event.atom) != (requestor, property)
                    || (mode == Mode::StallMidTransfer && sent == 3)
                {
                    continue;
                }
                let count = left.min(SEGMENT);
                // A zero-length segment ends the transfer.
                conn.change_property8(PropMode::REPLACE, requestor, property, utf8, &data[..count])
                    .unwrap();
                conn.flush().unwrap();
                transfer = (count > 0).then_some((requestor, property, left - count, sent + 1));
            }
            _ => {}
        }
    }
}
