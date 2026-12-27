//! Passes requests and responses between the NFC thread and the main thread. Only the main thread processes CTAP.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU32, Ordering};

use opensk::ctap::status_code::Ctap2StatusCode;

use crate::event;

/// The status returned to NFCCTAP_GETRESPONSE.
pub const PROCESSING: u8 = 1;
pub const UP_NEEDED: u8 = 2;
static STATUS: AtomicU8 = AtomicU8::new(PROCESSING);

static REQUEST: Slot = Slot::new();
static REPLY: Slot = Slot::new();
/// The numbers of the request in progress and of the last cancelled one. 0 means none.
static ACTIVE: AtomicU32 = AtomicU32::new(0);
static CANCEL: AtomicU32 = AtomicU32::new(0);

pub struct Message {
    pub id: u32,
    /// A number that changes with every new peer.
    pub session: u32,
    pub bytes: Vec<u8>,
}

struct Slot(AtomicPtr<Message>);

impl Slot {
    const fn new() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    fn swap(&self, new: *mut Message) -> Option<Message> {
        let old = self.0.swap(new, Ordering::AcqRel);
        (!old.is_null()).then(|| *unsafe { Box::from_raw(old) })
    }

    fn put(&self, message: Message) {
        self.swap(Box::into_raw(Box::new(message)));
    }

    fn take(&self) -> Option<Message> {
        self.swap(ptr::null_mut())
    }
}

pub fn post(message: Message) {
    REQUEST.put(message);
    event::notify(event::MESSAGE);
}

/// The peer left or asked to cancel.
pub fn cancel(id: u32) {
    CANCEL.store(id, Ordering::Release);
}

/// The status of request `id`. While it is still queued, any approval on screen is for USB, so it is "processing".
pub fn status(id: u32) -> u8 {
    if ACTIVE.load(Ordering::Acquire) == id {
        STATUS.load(Ordering::Acquire)
    } else {
        PROCESSING
    }
}

pub fn set_status(status: u8) {
    STATUS.store(status, Ordering::Release);
}

/// A response with another number belongs to a request whose peer has left, so it is dropped.
pub fn reply(id: u32) -> Option<Vec<u8>> {
    REPLY.take().filter(|m| m.id == id).map(|m| m.bytes)
}

/// Processes one pending request on the main thread.
pub fn serve(process: impl FnOnce(u32, Vec<u8>) -> Vec<u8>) {
    let Some(Message { id, session, bytes }) = REQUEST.take() else {
        return;
    };
    ACTIVE.store(id, Ordering::Release);
    // A request cancelled while queued ends without an approval vibration or a PIN check
    let bytes = if cancelled() {
        alloc::vec![Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8]
    } else {
        process(session, bytes)
    };
    ACTIVE.store(0, Ordering::Release);
    REPLY.put(Message { id, session, bytes });
}

/// Whether the NFC request in progress was cancelled.
pub fn cancelled() -> bool {
    let active = ACTIVE.load(Ordering::Acquire);
    // Numbers only increase. If a later request was cancelled, the peer of the earlier one is gone too
    active != 0 && CANCEL.load(Ordering::Acquire) >= active
}

/// Discards whatever was not picked up. Call after stopping the NFC thread.
pub fn clear() {
    REQUEST.take();
    REPLY.take();
}
