//! A local copy above the text limit gets one content-free notice and does not stop the session.
use super::*;

#[test]
fn a_too_large_local_copy_is_noted_and_ordinary_copies_go_on() {
    for mode in [Mode::Pair, group()] {
        let (ours, theirs) = pipes();
        let a = Device::start(&mode, 1, 2, Some(ours), None);
        let b = Device::start(&mode, 2, 1, Some(theirs), None);
        a.wait("ready", 1);
        b.wait("ready", 1);

        a.too_large_copy();
        a.wait("local_copy_too_large", 1);
        assert_eq!(a.said("local_copy_too_large"), 1);
        // Repeated too-large copies within the minute do not write another one.
        a.too_large_copy();
        b.copy("fresh");
        assert_eq!(a.receives().as_deref(), Some("fresh"));
        a.copy("answer");
        assert_eq!(b.receives().as_deref(), Some("answer"));
        assert_eq!(a.said("local_copy_too_large"), 1);
        assert_eq!(a.said("local_copy_selected"), 1);
        a.stop().unwrap();
        let _ = b.stop();
    }
}
