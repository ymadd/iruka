//! Iruka Passkey: an app that turns a Flipper Zero into a FIDO2 security key. OpenSK handles CTAP.
#![no_main]
#![no_std]

extern crate alloc;

use core::mem;

mod aes;
mod art;
mod art_u2f;
mod crypto;
mod env;
mod event;
mod isodep;
mod link;
mod menu;
mod nfc;
mod p256;
mod rt;
mod sha256;
mod store;
mod ui;
mod usb;

use opensk::ctap::main_hid::MainHid;
use opensk::ctap::{Channel, CtapState};

use crate::menu::{Error, Menu};

/// The start of the CTAPHID channel numbers that stand for NFC peers. USB numbers count up from 1 and never reach it.
const NFC_CHANNEL: u8 = 0xfe;

fn main(_args: *mut u8) -> i32 {
    let _ui = ui::Ui::open();
    let mut env = match env::FlipperEnv::new() {
        Ok(env) => env,
        Err(error) => return fail(error),
    };
    let mut state = CtapState::new(&mut env);
    let mut hid = MainHid::default();
    let Some(_usb) = usb::Usb::open() else {
        return fail(Error::Usb);
    };
    let Ok(mut menu) = Menu::open(&mut env) else {
        return fail(Error::Storage);
    };
    menu.show(&mut env);

    let mut packet = [0; 64];
    // A USB request has partly arrived
    let mut partial = false;
    loop {
        crypto::prepare(&mut env);
        // OpenSK waits only 100 ms for the rest. Doing anything else meanwhile would get the USB request rejected
        let (timeout, wanted) = if mem::take(&mut partial) {
            (Some(100), event::PACKET)
        } else {
            (menu.timeout(), event::ALL)
        };
        match event::wait(&mut packet, timeout, wanted) {
            event::PACKET => {
                usb::begin(&packet);
                partial = true;
                let mut status = None;
                for reply in hid.process_hid_packet(&mut env, &packet, false, &mut state) {
                    partial = false;
                    if !usb::send(reply) {
                        status = None;
                        break;
                    }
                    // The start of a CTAPHID_CBOR response. Later packets are not looked at
                    if status.is_none() {
                        status = Some(reply[7]);
                    }
                }
                usb::end();
                // May hold the credential ID of an SSH key, which must remain only in the key file on the PC
                packet = [0; 64];
                core::hint::black_box(&mut packet);
                if !partial {
                    menu.finish(&mut env, status);
                }
            }
            event::MESSAGE => {
                let mut status = None;
                link::serve(|session, bytes| {
                    let [_, a, b, c] = session.to_be_bytes();
                    let channel = Channel::MainHid([NFC_CHANNEL, a, b, c]);
                    let reply = state.process_command(&mut env, bytes, channel);
                    status = reply.first().copied().filter(|_| !link::cancelled());
                    reply
                });
                menu.finish(&mut env, status);
            }
            event::TIMEOUT => {
                if menu.timeout() == Some(0) {
                    menu.show(&mut env);
                }
            }
            event => {
                if menu.handle(event, &mut env, &mut state) {
                    crypto::clear();
                    return 0;
                }
            }
        }
    }
}

fn fail(error: Error) -> i32 {
    ui::show(error.page());
    event::wait(&mut [0; 64], None, event::BACK | event::LEFT);
    1
}
