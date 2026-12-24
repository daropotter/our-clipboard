//! A member which makes this device work all the time.
use super::flood::event_made;
use super::receipts::kinds;
use super::several::*;
use super::*;

const BOTH: [Version; 2] = [Version::First, Version::Second];

impl Steps<'_, '_> {
    /// From device 3 itself, in a round of its own.
    fn arrives(&mut self, event: &Arc<SignedTextEvent>) {
        self.offer(event);
        let at = self.at(3);
        self.session.receive(at).unwrap();
        self.session.take_stated().unwrap();
    }
    fn maintains(&mut self) {
        self.session.next_retry = 0;
        self.session.maintain(wire::now().unwrap()).unwrap();
    }
    fn texts(&self) -> Vec<String> {
        self.applied.try_iter().collect()
    }
}

/// Neither stating a clock nor sending text which is refused takes a commit each.
#[test]
fn clocks_which_come_too_fast_are_kept_in_memory_until_a_local_copy_needs_them() {
    let _alone = alone();
    let writes = scenario::count_writes();
    type Raise = fn(&Peer, u64) -> SignedTextEvent;
    let cases: [(&str, Raise); 3] = [
        ("statements", |c, clock| {
            c.protocol.clock_statement(clock).unwrap()
        }),
        ("too young", |c, clock| {
            event_made(c, clock, "young", wire::now().unwrap() + 1)
        }),
        ("expired", |c, clock| {
            event_made(c, clock, "old", wire::now().unwrap() - u64::from(TTL) - 400)
        }),
    ];
    for ((what, raise), version) in cases.iter().flat_map(|case| BOTH.map(|v| (case, v))) {
        let sent = Steps::run_as(version, |steps, c| {
            pass(u64::from(TTL) + 700);
            let before = writes.load(Ordering::Relaxed);
            for clock in 1..=100 {
                steps.arrives(&Arc::new(raise(c, clock * 10)));
                steps.maintains();
                pass(1);
            }
            assert!(writes.load(Ordering::Relaxed) - before <= 5, "{what}");
            assert!(steps.session.protocol.watermark() < 1000);
            assert_eq!(steps.session.clock(), 1000);
            // A connection which is made now says so.
            steps.session.publish_clock();
            let stated = steps.session.own.watermark.load(Ordering::Relaxed);
            assert_eq!(stated, 1000);
            steps.local_copy("after all of them");
            let copy = steps.session.outgoing.as_ref().unwrap();
            assert_eq!(copy.event.context().lamport, 1001);
            assert_eq!(steps.session.stated, 0);
            pass(400);
            // The link can be busy with a clock request.
            steps.pass_copy();
            // The last one is written without a local copy as well.
            steps.arrives(&Arc::new(raise(c, 2000)));
            pass(500);
            steps.session.take_stated().unwrap();
            assert_eq!(steps.session.protocol.watermark(), 2000, "{what}");
            assert!(steps.texts().is_empty());
        });
        assert!(kinds(&sent[1], Kind::Event) > 0);
    }
}
/// The date is set back while a stated clock is only in memory.
#[test]
fn a_clock_in_memory_which_is_not_plausible_any_more_is_never_written() {
    let _alone = alone();
    Steps::run_as(Version::Second, |steps, c| {
        let wall = steps.session.own.wall.clone();
        steps.session.clock_writes = Allowance::default();
        (0..5).for_each(|_| {
            let now = wire::now().unwrap();
            steps.session.clock_writes.take(limit::CLOCKS, now);
        });
        let statement = c.protocol.clock_statement(wall.ceiling()).unwrap();
        steps.arrives(&Arc::new(statement));
        assert_eq!(steps.session.clock(), wall.ceiling());
        wall.set(0);
        let now = wire::now().unwrap();
        steps.session.check_own_clock(now).unwrap();
        pass(10_000);
        steps.session.take_stated().unwrap();
        assert_eq!(steps.session.protocol.watermark(), 0);
        assert!(
            steps
                .session
                .peers
                .channels
                .iter()
                .all(|c| c.link.is_none())
        );
    });
}
