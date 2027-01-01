//! Shared event pin recording for privacy and tamper events.

use core_ipc::EventPin;

use crate::service::Shared;

/// Upper bound of pins kept in memory for the next live frame.
pub const MAX_RECENT_EVENTS: usize = 256;

/// Stores one event pin in SQLite and queues it for the next sampler frame.
pub fn record_event(shared: &Shared, pin: &EventPin, before: Option<&str>, after: Option<&str>) {
    if let Ok(store) = shared.store.lock() {
        if let Err(err) = store.insert_event(pin, before, after) {
            eprintln!("cannot store event pin: {err}");
        }
    }
    if let Ok(mut recent) = shared.recent_events.lock() {
        recent.push(pin.clone());
        if recent.len() > MAX_RECENT_EVENTS {
            let remove = recent.len() - MAX_RECENT_EVENTS;
            recent.drain(..remove);
        }
    }
}
