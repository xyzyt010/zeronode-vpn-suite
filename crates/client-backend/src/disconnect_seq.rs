//! UI→backend Disconnect preemption sequence.
//!
//! The backend command loop is single-threaded: while it awaits a long Tor
//! handler (3s settle + 20s DNS probe + traffic proofs), a queued Disconnect
//! cannot run, so the click looks dead. The UI bumps this sequence on every
//! Disconnect click (UI thread, instant); long backend operations snapshot it
//! on entry and abort early when it changes, freeing the loop to run the
//! real teardown. No passwords, no state — just a counter.

use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Called on the UI thread the moment any Disconnect button is clicked.
pub fn user_requested_disconnect() {
    SEQ.fetch_add(1, Ordering::SeqCst);
}

/// Backend: snapshot the current sequence before a long cancellable section.
pub fn current() -> u64 {
    SEQ.load(Ordering::SeqCst)
}

/// Backend: true when a Disconnect click landed after `before`.
pub fn changed_since(before: u64) -> bool {
    SEQ.load(Ordering::SeqCst) != before
}
