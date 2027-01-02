//! Two running sessions over a plain TCP connection, without a relay.
use super::*;
use crate::transport::outbound::{RelayParts, connect_pair_direct};
use std::net::{Ipv4Addr, TcpListener, TcpStream};

fn a_text_goes_over_plain_tcp_and_is_acknowledged(mode: Mode) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dialled = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let accepted = listener.accept().unwrap().0;
    let end = |seed: u8, peer: u8, socket| {
        connect_pair_direct(&mode.end(&process(seed), peer), socket, None).unwrap()
    };
    let ((input_a, output_a, _a), (input_b, output_b, _b)): (RelayParts, RelayParts) =
        thread::scope(|scope| {
            let first = scope.spawn(|| end(1, 2, dialled));
            let second = end(2, 1, accepted);
            (first.join().unwrap(), second)
        });
    let streams: Streams = (Box::new(input_a), Box::new(output_a));
    let a = Device::start(&mode, 1, 2, Some(streams), None);
    let streams: Streams = (Box::new(input_b), Box::new(output_b));
    let b = Device::start(&mode, 2, 1, Some(streams), None);
    a.wait("ready", 1);
    b.wait("ready", 1);
    a.copy("over plain TCP");
    assert_eq!(b.receives().as_deref(), Some("over plain TCP"));
    a.wait("peer_application_confirmed", 1);
    a.stop().unwrap();
    b.stop().unwrap();
}
#[test]
fn a_text_goes_over_plain_tcp_between_an_approved_pair() {
    a_text_goes_over_plain_tcp_and_is_acknowledged(Mode::Pair);
}
#[test]
fn a_text_goes_over_plain_tcp_between_group_members() {
    a_text_goes_over_plain_tcp_and_is_acknowledged(group());
}
