//! Lets the main thread wait for USB and NFC requests and button input.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use flipperzero_sys as sys;

pub const PACKET: u32 = 1 << 0;
/// An NFC request arrived.
pub const MESSAGE: u32 = 1 << 1;
/// USB was connected or disconnected.
pub const LINK: u32 = 1 << 2;
pub const BACK: u32 = 1 << 3;
pub const LEFT: u32 = 1 << 4;
pub const RIGHT: u32 = 1 << 5;
pub const UP: u32 = 1 << 6;
pub const DOWN: u32 = 1 << 7;
/// The moment of the press.
pub const OK: u32 = 1 << 8;
/// A long press of OK.
pub const HOLD: u32 = 1 << 9;
/// Save on the keyboard.
pub const TYPED: u32 = 1 << 10;
/// OK was pressed after the current screen appeared. Not an event to wait for; it allows `HOLD` to be accepted.
pub const ARMED: u32 = 1 << 11;

pub const KEYS: u32 = BACK | LEFT | RIGHT | UP | DOWN | OK | HOLD | TYPED;
pub const ALL: u32 = PACKET | MESSAGE | LINK | KEYS;

/// Timed out, or there was nothing to read.
pub const TIMEOUT: u32 = 0;

const WAKE: u32 = 1 << 0;
const FLAG_ERROR: u32 = 1 << 31;
const WAIT_FOREVER: u32 = u32::MAX;

static MAIN_THREAD: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
/// Events not handled yet. furi_thread_flags_clear can lose a notification when it races with an interrupt,
/// so thread flags are used only as a wake-up signal.
static PENDING: AtomicU32 = AtomicU32::new(0);

/// Sends later notifications to the calling thread.
pub fn bind_current_thread() {
    let id = unsafe { sys::furi_thread_get_current_id() };
    MAIN_THREAD.store(id.cast(), Ordering::Release);
}

/// Called from interrupts and the GUI thread.
pub fn notify(flags: u32) {
    PENDING.fetch_or(flags, Ordering::AcqRel);
    let thread: sys::FuriThreadId = MAIN_THREAD.load(Ordering::Acquire).cast();
    unsafe { sys::furi_thread_flags_set(thread, WAKE) };
}

/// Discards button input left over from the previous screen.
pub fn discard(flags: u32) {
    PENDING.fetch_and(!flags, Ordering::AcqRel);
}

pub fn is_armed() -> bool {
    PENDING.load(Ordering::Acquire) & ARMED != 0
}

/// Takes just one of `wanted`. Other events and the rest stay for the next call.
pub fn wait(packet: &mut [u8; 64], timeout_ms: Option<u32>, wanted: u32) -> u32 {
    loop {
        let pending = PENDING.load(Ordering::Acquire) & wanted;
        // In the order buttons, USB, NFC
        let event = match (pending & (KEYS | LINK), pending & PACKET) {
            (0, 0) => pending,
            (0, packet) => packet,
            (keys, _) => keys.isolate_lowest_one(),
        };
        if event != 0 {
            discard(event);
            if event == PACKET && !crate::usb::receive(packet) {
                return TIMEOUT;
            }
            return event;
        }
        let flags = unsafe {
            sys::furi_thread_flags_wait(
                WAKE,
                sys::FuriFlagWaitAny.0,
                timeout_ms.unwrap_or(WAIT_FOREVER),
            )
        };
        if flags & FLAG_ERROR != 0 {
            return TIMEOUT;
        }
    }
}
