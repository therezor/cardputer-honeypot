//! When to speak: at once for someone new, then one summary for each every
//! ten minutes, and never more than a handful of messages at a time.

use std::collections::{HashMap, VecDeque};

/// A first alert waits this long, so it can say who and what.
const FIRST: u64 = 4;
/// Then this long between two alerts about one person.
const AGAIN: u64 = 600;
/// People alerted one by one in [`AGAIN`]. A crowd past that, or a flood of
/// forged addresses, comes as one message.
const ONE_BY_ONE: usize = 8;
/// Messages kept while offline.
const QUEUE_MAX: usize = 50;

#[derive(Debug, Default)]
pub struct Pace {
    /// When each person's next alert goes.
    due: HashMap<String, u64>,
    /// When each person's last one went.
    told: HashMap<String, u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Alert {
    One(String),
    Crowd(Vec<String>),
}

impl Pace {
    /// Something alarming from `key`.
    pub fn note(&mut self, key: &str, now: u64) {
        let at = match self.told.get(key) {
            Some(t) => (t + AGAIN).max(now),
            None => now + FIRST,
        };
        self.due.entry(key.into()).or_insert(at);
    }

    pub fn forget(&mut self, key: &str) {
        self.due.remove(key);
        self.told.remove(key);
    }

    /// Seconds until the next alert goes, or None.
    pub fn due(&self, now: u64) -> Option<u64> {
        self.due.values().min().map(|t| t.saturating_sub(now))
    }

    pub fn take(&mut self, now: u64) -> Vec<Alert> {
        self.told.retain(|_, t| *t + AGAIN * 6 > now);
        let mut ready: Vec<String> = self
            .due
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(k, _)| k.clone())
            .collect();
        ready.sort();
        let lately = self.told.values().filter(|t| **t + AGAIN > now).count();
        for k in &ready {
            self.due.remove(k);
            self.told.insert(k.clone(), now);
        }
        if ready.len() > 1 && lately + ready.len() > ONE_BY_ONE {
            return vec![Alert::Crowd(ready)];
        }
        ready.into_iter().map(Alert::One).collect()
    }
}

/// Messages on their way out, one at a time.
#[derive(Debug, Default)]
pub struct Outbox {
    queue: VecDeque<String>,
    /// Not before this.
    after: u64,
    fails: u32,
    dropped: u32,
}

impl Outbox {
    pub fn push(&mut self, text: String) {
        if self.queue.len() >= QUEUE_MAX {
            self.queue.pop_front();
            self.dropped += 1;
        }
        self.queue.push_back(text);
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn clear(&mut self) {
        *self = Outbox::default();
    }

    /// Seconds until the first may go, or None when nothing waits.
    pub fn due(&self, now: u64) -> Option<u64> {
        (!self.queue.is_empty()).then(|| self.after.saturating_sub(now))
    }

    /// The message to send now. It stays first until [`sent`](Outbox::sent).
    pub fn next(&self, now: u64) -> Option<String> {
        let text = self.queue.front().filter(|_| self.after <= now)?;
        Some(match self.dropped {
            0 => text.clone(),
            n => format!("{text}\n\n({n} older alerts were lost while offline.)"),
        })
    }

    pub fn sent(&mut self) {
        self.queue.pop_front();
        self.fails = 0;
        self.dropped = 0;
        self.after = 0;
    }

    /// Tries again after `wait`, or later each time: 15 s up to an hour.
    pub fn failed(&mut self, now: u64, wait: Option<u64>) {
        let grow = 15u64 << self.fails.min(8);
        self.fails += 1;
        self.after = now + wait.unwrap_or(grow.min(3600));
    }

    /// The network is back: no reason to wait out the rest.
    pub fn retry_now(&mut self) {
        self.after = 0;
        self.fails = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_at_once_then_every_ten_minutes() {
        let mut p = Pace::default();
        p.note("a", 100);
        p.note("a", 101);
        assert_eq!(p.due(101), Some(3));
        assert_eq!(p.take(103), []);
        assert_eq!(p.take(104), [Alert::One("a".into())]);
        p.note("a", 110);
        p.note("b", 110);
        assert_eq!(p.take(120), [Alert::One("b".into())]);
        assert_eq!(p.due(120), Some(584));
        assert_eq!(p.take(704), [Alert::One("a".into())]);
        assert_eq!(p.due(704), None);
    }

    #[test]
    fn a_crowd_is_one_message() {
        let mut p = Pace::default();
        for i in 0..300 {
            p.note(&format!("{i:03}"), 0);
        }
        let a = p.take(10);
        assert!(matches!(&a[..], [Alert::Crowd(all)] if all.len() == 300));
    }

    #[test]
    fn offline_messages_wait_and_back_off() {
        let mut o = Outbox::default();
        for i in 0..60 {
            o.push(i.to_string());
        }
        assert_eq!(o.len(), 50);
        assert!(o.next(0).unwrap().starts_with("10\n\n(10 older"));
        o.failed(0, None);
        assert_eq!((o.next(14), o.due(5)), (None, Some(10)));
        for _ in 0..20 {
            o.failed(0, None);
        }
        assert_eq!(o.due(0), Some(3600));
        o.failed(0, Some(7));
        assert_eq!(o.due(0), Some(7));
        o.retry_now();
        o.sent();
        assert_eq!(o.next(0).as_deref(), Some("11"));
    }
}
