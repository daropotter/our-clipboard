use crate::gnome::Adapter;
use std::time::{Duration, Instant};

pub struct Watcher {
    adapter: Adapter,
    revision: u64,
    next_sample: Instant,
}
impl Watcher {
    pub fn new(adapter: Adapter) -> Result<Self, &'static str> {
        let revision = adapter.state()?.0;
        Ok(Self {
            adapter,
            revision,
            next_sample: Instant::now(),
        })
    }
    pub fn changed(&mut self) -> Result<bool, &'static str> {
        if Instant::now() < self.next_sample {
            return Ok(false);
        }
        self.next_sample = Instant::now() + Duration::from_millis(100);
        let revision = self.adapter.state()?.0;
        let changed = revision != self.revision;
        self.revision = revision;
        Ok(changed)
    }

    /// Whether there is a newer copy than the last one which was reported.
    pub fn superseded(&mut self) -> Result<bool, &'static str> {
        self.next_sample = Instant::now();
        Ok(self.adapter.state()?.0 != self.revision)
    }

    /// Replaces only the last copy which was reported. The new one is not reported.
    pub fn apply(&mut self, text: &str, marker: &[u8; 32]) -> Result<(), &'static str> {
        self.next_sample = Instant::now();
        self.revision = self.adapter.apply(text, marker, self.revision)?;
        Ok(())
    }
}
