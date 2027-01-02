//! What carries the inner TLS and everything above it.
use super::*;

pub(super) enum Carrier {
    /// Messages in a room of the WSS relay.
    Room(Box<ByteStream>),
    /// A plain TCP connection to the peer itself. Only tests make one so far.
    #[cfg_attr(not(test), allow(dead_code))]
    Direct(Network),
}
impl Carrier {
    pub(super) fn network(&mut self) -> R<&mut Network> {
        match self {
            Self::Room(stream) => stream.network(),
            Self::Direct(network) => Ok(network),
        }
    }
    /// What it has taken already and the socket has not.
    pub(super) fn send_pending(&mut self) -> io::Result<()> {
        match self {
            Self::Room(stream) => stream.send_pending(),
            Self::Direct(_) => Ok(()),
        }
    }
}
impl Read for Carrier {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Room(stream) => stream.read(b),
            Self::Direct(network) => network.read(b),
        }
    }
}
impl Write for Carrier {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Self::Room(stream) => stream.write(b),
            Self::Direct(network) => network.write(b),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Room(stream) => stream.flush(),
            Self::Direct(network) => network.flush(),
        }
    }
}
