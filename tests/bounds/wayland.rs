//! Data-control selection owner that controls each transfer pipe directly.
use super::Mode;
use std::{fs::File, io::Write, os::fd::OwnedFd};
use wayland_client::{
    Connection, Dispatch, Proxy, QueueHandle, delegate_noop, event_created_child,
    protocol::{wl_registry, wl_seat::WlSeat},
};
use wayland_protocols::ext::data_control::v1::client::{
    ext_data_control_device_v1::{self, ExtDataControlDeviceV1 as ExtDevice},
    ext_data_control_manager_v1::ExtDataControlManagerV1 as ExtManager,
    ext_data_control_offer_v1::ExtDataControlOfferV1 as ExtOffer,
    ext_data_control_source_v1::{self, ExtDataControlSourceV1 as ExtSource},
};
use wayland_protocols_wlr::data_control::v1::client::{
    zwlr_data_control_device_v1::{self, ZwlrDataControlDeviceV1 as WlrDevice},
    zwlr_data_control_manager_v1::ZwlrDataControlManagerV1 as WlrManager,
    zwlr_data_control_offer_v1::ZwlrDataControlOfferV1 as WlrOffer,
    zwlr_data_control_source_v1::{self, ZwlrDataControlSourceV1 as WlrSource},
};

struct State {
    ext: Option<ExtManager>,
    wlr: Option<WlrManager>,
    seat: Option<WlSeat>,
    mode: Mode,
    bytes: usize,
}

pub fn serve(mode: Mode, bytes: usize) {
    let connection = Connection::connect_to_env().unwrap();
    let mut queue = connection.new_event_queue();
    let qh = queue.handle();
    let mut state = State {
        ext: None,
        wlr: None,
        seat: None,
        mode,
        bytes,
    };
    connection.display().get_registry(&qh, ());
    queue.roundtrip(&mut state).unwrap();
    let seat = state.seat.as_ref().unwrap();
    const MIME: &str = "text/plain;charset=utf-8";
    if let Some(manager) = &state.ext {
        let source = manager.create_data_source(&qh, ());
        source.offer(MIME.into());
        manager
            .get_data_device(seat, &qh, ())
            .set_selection(Some(&source));
    } else {
        let manager = state.wlr.as_ref().unwrap();
        let source = manager.create_data_source(&qh, ());
        source.offer(MIME.into());
        manager
            .get_data_device(seat, &qh, ())
            .set_selection(Some(&source));
    }
    queue.roundtrip(&mut state).unwrap();
    super::ready();
    loop {
        queue.blocking_dispatch(&mut state).unwrap();
    }
}

/// Shared with the GNOME owner: both are handed the write end of a pipe.
pub fn send(fd: OwnedFd, mode: Mode, bytes: usize) {
    std::thread::spawn(move || {
        let mut pipe = File::from(fd);
        if let Some(content) = mode.fixed() {
            let _ = pipe.write_all(content);
            return;
        }
        let chunk = [b'x'; 64 * 1024];
        let mut left = match mode {
            Mode::Silent => 0,
            Mode::StallMidTransfer => 1024 * 1024,
            _ => bytes,
        };
        while left > 0 {
            let count = left.min(chunk.len());
            if pipe.write_all(&chunk[..count]).is_err() {
                return; // The reader stopped at its limit or deadline.
            }
            left -= count;
        }
        if matches!(mode, Mode::Silent | Mode::StallMidTransfer) {
            // Keep the pipe open without ever finishing the transfer.
            loop {
                std::thread::park();
            }
        }
    });
}

impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = event
        {
            if interface == ExtManager::interface().name {
                state.ext = Some(registry.bind(name, 1, qh, ()));
            } else if interface == WlrManager::interface().name {
                state.wlr = Some(registry.bind(name, 1, qh, ()));
            } else if interface == WlSeat::interface().name && state.seat.is_none() {
                state.seat = Some(registry.bind(name, 1, qh, ()));
            }
        }
    }
}

delegate_noop!(State: ignore WlSeat);
delegate_noop!(State: ignore ExtManager);
delegate_noop!(State: ignore WlrManager);
delegate_noop!(State: ignore ExtOffer);
delegate_noop!(State: ignore WlrOffer);

macro_rules! data_control {
    ($device:ty, $device_event:ident, $offer:ty, $source:ty, $source_event:ident) => {
        impl Dispatch<$device, ()> for State {
            fn event(
                _: &mut Self,
                _: &$device,
                _: $device_event::Event,
                _: &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
            }
            event_created_child!(State, $device, [0 => ($offer, ())]);
        }
        impl Dispatch<$source, ()> for State {
            fn event(
                state: &mut Self,
                _: &$source,
                event: $source_event::Event,
                _: &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
                if let $source_event::Event::Send { fd, .. } = event {
                    send(fd, state.mode, state.bytes);
                }
            }
        }
    };
}
data_control!(
    ExtDevice,
    ext_data_control_device_v1,
    ExtOffer,
    ExtSource,
    ext_data_control_source_v1
);
data_control!(
    WlrDevice,
    zwlr_data_control_device_v1,
    WlrOffer,
    WlrSource,
    zwlr_data_control_source_v1
);
