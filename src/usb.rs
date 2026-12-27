//! USB communication through the firmware's U2F HID interface.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use flipperzero_sys as sys;

use crate::event;

/// The status register of USB endpoint 1. If bits 4-5 are 0b10, the previous packet has been handed to the PC.
const ENDPOINT: *const u16 = 0x4000_6804 as *const u16;
const SEND_TIMEOUT_MS: u32 = 500;
const KEEPALIVE_INTERVAL_MS: u32 = 100;

/// The PC did not take the last packet. Until it takes one again, do not wait on every transmission.
static STALLED: AtomicBool = AtomicBool::new(false);
/// The peer of the request in progress. 0 means none (CTAPHID does not use that number).
static CHANNEL: AtomicU32 = AtomicU32::new(0);
static LAST_SIGN: AtomicU32 = AtomicU32::new(0);

/// Appears as a FIDO key only while open, and restores the original USB mode when closed.
pub struct Usb {
    previous: *mut sys::FuriHalUsbInterface,
}

unsafe extern "C" fn on_event(ev: sys::HidU2fEvent, _context: *mut c_void) {
    match ev {
        sys::HidU2fRequest => event::notify(event::PACKET),
        sys::HidU2fConnected | sys::HidU2fDisconnected => event::notify(event::LINK),
        _ => {}
    }
}

impl Usb {
    /// `None` if USB is locked to another use.
    pub fn open() -> Option<Self> {
        unsafe {
            let previous = sys::furi_hal_usb_get_config();
            if !sys::furi_hal_usb_set_config(&raw mut sys::usb_hid_u2f, ptr::null_mut()) {
                return None;
            }
            sys::furi_hal_hid_u2f_set_callback(Some(on_event), ptr::null_mut());
            Some(Self { previous })
        }
    }
}

impl Drop for Usb {
    fn drop(&mut self) {
        unsafe {
            sys::furi_hal_hid_u2f_set_callback(None, ptr::null_mut());
            sys::furi_hal_usb_set_config(self.previous, ptr::null_mut());
        }
    }
}

fn tick() -> u32 {
    unsafe { sys::furi_get_tick() }
}

/// Returns `false` if the PC does not take it.
/// The firmware's send function waits forever for the PC, so it is called only once the endpoint is free.
/// shortcut: if the PC resets USB during a send, the firmware may keep waiting even though the endpoint looks free
/// (if replugging does not help, reboot the Flipper).
/// If this happens on real devices, replace the USB interface with our own, including sending.
pub fn send(mut packet: [u8; 64]) -> bool {
    let start = tick();
    while unsafe { ENDPOINT.read_volatile() } & 0x30 != 0x20 {
        if STALLED.load(Ordering::Relaxed) || tick().wrapping_sub(start) >= SEND_TIMEOUT_MS {
            STALLED.store(true, Ordering::Relaxed);
            return false;
        }
        unsafe { sys::furi_delay_ms(1) };
    }
    STALLED.store(false, Ordering::Relaxed);
    unsafe { sys::furi_hal_hid_u2f_send_response(packet.as_mut_ptr(), 64) };
    connected()
}

pub fn connected() -> bool {
    unsafe { sys::furi_hal_hid_u2f_is_connected() }
}

/// Starts processing a request. Call `end` when finished.
pub fn begin(packet: &[u8; 64]) {
    // A request arrived, so the PC is alive: wait for it again
    STALLED.store(false, Ordering::Relaxed);
    let [a, b, c, d, ..] = *packet;
    CHANNEL.store(u32::from_be_bytes([a, b, c, d]), Ordering::Relaxed);
    LAST_SIGN.store(tick(), Ordering::Relaxed);
}

pub fn end() {
    CHANNEL.store(0, Ordering::Relaxed);
}

/// Sends "processing" now and then, so the PC does not time out during long computations.
pub fn keepalive() {
    let channel = CHANNEL.load(Ordering::Relaxed);
    let now = tick();
    if channel == 0 || now.wrapping_sub(LAST_SIGN.load(Ordering::Relaxed)) < KEEPALIVE_INTERVAL_MS {
        return;
    }
    LAST_SIGN.store(now, Ordering::Relaxed);
    let mut packet = [0; 64];
    packet[..4].copy_from_slice(&channel.to_be_bytes());
    packet[4..8].copy_from_slice(&[0xbb, 0, 1, 1]);
    send(packet);
}

pub fn receive(packet: &mut [u8; 64]) -> bool {
    packet.fill(0);
    unsafe { sys::furi_hal_hid_u2f_get_request(packet.as_mut_ptr()) != 0 }
}
