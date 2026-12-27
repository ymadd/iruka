//! Acts as a FIDO key over NFC. The radio and the thread are left to the firmware's nfc_* functions.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::slice;

use flipperzero_sys as sys;

use crate::isodep::{Action, Card};
use crate::link;

/// The shortest time before a response. Same value as iso14443_3a_listener.
const FDT_LISTEN_FC: u32 = 1172;

/// FuriHalNfcEventInternalTypeIrq in the firmware.
const FLAG_NFC_INTERRUPT: u32 = 1 << 1;

/// Appears as a FIDO key to readers only while open.
pub struct Nfc(*mut Inner);

struct Inner {
    nfc: *mut sys::Nfc,
    tx: *mut sys::BitBuffer,
    card: Card,
}

/// Called from the firmware's NFC thread (highest priority, 8 KB stack).
unsafe extern "C" fn on_event(event: sys::NfcEvent, context: *mut c_void) -> sys::NfcCommand {
    let this = unsafe { &mut *context.cast::<Inner>() };
    match event.type_ {
        sys::NfcEventTypeRxEnd => {
            let rx = event.data.buffer;
            let action = unsafe {
                if !sys::iso14443_crc_check(sys::Iso14443CrcTypeA, rx) {
                    return sys::NfcCommandContinue;
                }
                sys::iso14443_crc_trim(rx);
                let data = sys::bit_buffer_get_data(rx);
                this.card.receive(slice::from_raw_parts(
                    data,
                    sys::bit_buffer_get_size_bytes(rx),
                ))
            };
            if matches!(action, Action::Send | Action::Deselect) {
                unsafe {
                    sys::bit_buffer_copy_bytes(this.tx, this.card.tx.as_ptr(), this.card.tx.len());
                    sys::iso14443_crc_append(sys::Iso14443CrcTypeA, this.tx);
                    // If sending fails, the reader asks again with R(NAK)
                    sys::nfc_listener_tx(this.nfc, this.tx);
                }
                if field_lost() {
                    this.card.reset();
                    return sys::NfcCommandSleep;
                }
            }
            if matches!(action, Action::Deselect | Action::Halt) {
                return sys::NfcCommandSleep;
            }
        }
        sys::NfcEventTypeFieldOff
        | sys::NfcEventTypeListenerActivated
        | sys::NfcEventTypeUserAbort => this.card.reset(),
        _ => {}
    }
    sys::NfcCommandContinue
}

/// Whether the reader's field is gone. The firmware discards all pending events each time it transmits
/// (furi_hal_nfc_event_wait_for_specific_irq), so FieldOff alone can miss a peer that left while we were waiting.
pub fn field_lost() -> bool {
    for _ in 0..3 {
        if unsafe { sys::furi_hal_nfc_field_is_present() } {
            return false;
        }
        unsafe { sys::furi_delay_ms(1) };
    }
    true
}

impl Nfc {
    pub fn open() -> Self {
        // With a reader nearby, an interrupt from before the NFC thread starts can be delivered to this thread.
        // Then nobody reads it and no further interrupt comes. It is very unlikely to happen twice in a row
        for _ in 0..3 {
            let nfc = Self::start();
            unsafe {
                sys::furi_delay_ms(1);
                if sys::furi_thread_flags_get() & FLAG_NFC_INTERRUPT == 0 {
                    return nfc;
                }
            }
        }
        Self::start()
    }

    fn start() -> Self {
        unsafe {
            let nfc = sys::nfc_alloc();
            sys::nfc_config(nfc, sys::NfcModeListener, sys::NfcTechIso14443a);
            sys::nfc_set_fdt_listen_fc(nfc, FDT_LISTEN_FC);
            // Four bytes starting with 0x08 mark a UID that changes every time, so the owner cannot be tracked
            let mut uid = [8; 4];
            sys::furi_hal_random_fill_buf(uid[1..].as_mut_ptr(), 3);
            sys::nfc_iso14443a_listener_set_col_res_data(
                nfc,
                uid.as_mut_ptr(),
                4,
                [0x04, 0x00].as_mut_ptr(),
                0x20,
            );
            let tx = sys::bit_buffer_alloc(256);
            let inner = Box::into_raw(Box::new(Inner {
                nfc,
                tx,
                card: Card::new(),
            }));
            sys::nfc_start(nfc, Some(on_event), inner.cast());
            Self(inner)
        }
    }
}

impl Drop for Nfc {
    fn drop(&mut self) {
        unsafe {
            // Waits for the callback to finish, so nobody touches it after this
            sys::nfc_stop((*self.0).nfc);
            let inner = Box::from_raw(self.0);
            sys::nfc_free(inner.nfc);
            sys::bit_buffer_free(inner.tx);
        }
        link::clear();
    }
}
