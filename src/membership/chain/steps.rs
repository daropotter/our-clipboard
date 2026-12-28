//! Lets a test say how much work it allows. A clock would depend on the computer.
thread_local! {
    static LEFT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}
/// Runs `work`, which must not look at more than `most` revisions, and returns how many it was.
pub fn at_most<T>(most: u64, work: impl FnOnce() -> T) -> (T, u64) {
    LEFT.set(Some(most));
    let done = work();
    let left = LEFT.replace(None).unwrap();
    (done, most - left)
}
pub fn count() {
    if let Some(left) = LEFT.get() {
        LEFT.set(None);
        LEFT.set(Some(left.checked_sub(1).expect("too much work")));
    }
}
