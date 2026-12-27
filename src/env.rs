//! Provides what OpenSK needs (random, clock, approval, transport, storage, cryptography) through the Flipper API.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::mem;

use flipperzero_sys as sys;
use opensk::api::clock::Clock;
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::customization::{CustomizationImpl, DEFAULT_CUSTOMIZATION};
use opensk::api::key_store::Helper;
use opensk::api::rng::Rng;
use opensk::api::rng::rand_core::{TryCryptoRng, TryRng, utils};
use opensk::api::user_presence::{UserPresence, UserPresenceError, UserPresenceWaitResult};
use opensk::ctap::Channel;
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::env::Env;

use crate::art;
use crate::crypto::FlipperCrypto;
use crate::event;
use crate::link;
use crate::menu::Error;
use crate::store::{MAX_PASSKEYS, Store};
use crate::ui::{self, Page, Text};
use crate::usb;

/// Limits parsing time and the memory for parsed items. Ordinary requests have at most about 150 elements.
const MAX_CBOR_ITEMS: usize = 256;

/// What to ask the user.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Kind {
    Register,
    SignIn,
    Erase,
    /// Asks the user to choose one of several keys.
    #[default]
    Select,
}

/// The request being processed.
#[derive(Default)]
pub struct Request {
    pub kind: Kind,
    nfc: bool,
    pub site: Text,
    /// Approval was requested, or holding the device near was taken as approval.
    pub asked: bool,
}

impl Request {
    /// Android turns its field off about 0.8 s after a request, so there is no time to press OK after tapping.
    /// Erasing everything cannot be undone, so OK is required even over NFC
    fn is_silent(&self) -> bool {
        self.nfc && self.kind != Kind::Erase
    }

    fn page(&self) -> Page {
        let via = if self.nfc { c"via NFC" } else { c"via USB" };
        let (title, art) = match self.kind {
            Kind::Erase => {
                return Page::danger(c"Erase ALL?")
                    .line(40, 27, via)
                    .center(45, c"Every site will stop working");
            }
            Kind::Register => (c"Register?", &art::KEY_PLUS),
            Kind::SignIn => (c"Sign in?", &art::KEY),
            Kind::Select => (c"Use this key?", &art::KEY),
        };
        Page::default()
            .title(40, 14, title)
            .art(art, 2, 1)
            .line(40, 27, via)
            .site(None, 45, 124, self.site.clone())
            .left(c"Deny")
            .ok(c"OK")
    }
}

/// Counts CBOR elements without expanding them. For broken CBOR, counts up to the broken part.
fn count_cbor_items(mut bytes: &[u8]) -> usize {
    let mut count = 0;
    while let Some((head, rest)) = bytes.split_first() {
        count += 1;
        let extra = match head & 0x1f {
            info @ 24..=27 => 1 << (info - 24),
            _ => 0,
        };
        let Some((argument, rest)) = rest.split_at_checked(extra) else {
            break;
        };
        let value = argument.iter().fold(0, |v, b| v << 8 | usize::from(*b));
        let length = match (head >> 5, extra) {
            (2 | 3, 0) => usize::from(head & 0x1f),
            (2 | 3, _) => value,
            _ => 0,
        };
        bytes = rest.get(length..).unwrap_or_default();
    }
    count
}

/// As a static, the compiler can remove code for unused settings (such as enterprise attestation).
static CUSTOMIZATION: CustomizationImpl = CustomizationImpl {
    // Upper limit of the receive buffer
    max_msg_size: 2048,
    // One of our credentials takes about 270 bytes. Six could make a request longer than 2048 bytes
    max_credential_count_in_list: Some(5),
    max_supported_resident_keys: MAX_PASSKEYS,
    ..DEFAULT_CUSTOMIZATION
};

pub struct FlipperEnv {
    store: Store,
    request: Request,
    last_tick: u32,
    wraps: u32,
}

impl FlipperEnv {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            store: Store::open()?,
            request: Request::default(),
            last_tick: 0,
            wraps: 0,
        })
    }

    /// A finished request.
    pub fn take_request(&mut self) -> Request {
        mem::take(&mut self.request)
    }

    /// The 32-bit tick wraps after about 49 days, so the number of wraps is added to get a clock that never goes back.
    fn now_ms(&mut self) -> u64 {
        let tick = unsafe { sys::furi_get_tick() };
        if tick < self.last_tick {
            self.wraps += 1;
        }
        self.last_tick = tick;
        u64::from(self.wraps) << 32 | u64::from(tick)
    }
}

impl TryRng for FlipperEnv {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        unsafe { sys::furi_hal_random_fill_buf(dest.as_mut_ptr(), dest.len() as u32) };
        Ok(())
    }
}

impl TryCryptoRng for FlipperEnv {}
impl Rng for FlipperEnv {}

impl Clock for FlipperEnv {
    type Timer = u64;

    fn make_timer(&mut self, milliseconds: usize) -> u64 {
        self.now_ms() + milliseconds as u64
    }

    fn is_elapsed(&mut self, deadline: &u64) -> bool {
        self.now_ms() >= *deadline
    }
}

impl HidConnection for FlipperEnv {
    fn send(&mut self, packet: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        // The "waiting for approval" OpenSK sends while processing NFC. Over NFC, the NFC thread extends the wait itself
        if packet[0] == crate::NFC_CHANNEL {
            return Ok(());
        }
        usb::send(*packet)
            .then_some(())
            .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
    }

    fn recv(&mut self, packet: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        Ok(
            match event::wait(packet, Some(timeout_ms as u32), event::PACKET) {
                event::PACKET => RecvStatus::Received(UsbEndpoint::MainHid),
                _ => RecvStatus::Timeout,
            },
        )
    }
}

impl UserPresence for FlipperEnv {
    fn check_init(&mut self) {
        link::set_status(link::UP_NEEDED);
        self.request.asked = true;
        if !self.request.is_silent() {
            ui::ask(self.request.page());
        }
        ui::alert();
    }

    fn wait_with_timeout(
        &mut self,
        packet: &mut [u8; 64],
        timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        if link::cancelled() {
            return Ok((Err(UserPresenceError::Canceled), RecvStatus::Timeout));
        }
        if self.request.is_silent() {
            return Ok((Ok(()), RecvStatus::Timeout));
        }
        // The next NFC request is not taken until this one is finished
        let wanted = event::PACKET | event::KEYS;
        let approval = match self.request.kind {
            Kind::Erase => event::HOLD,
            _ => event::OK,
        };
        Ok(match event::wait(packet, Some(timeout_ms as u32), wanted) {
            event if event == approval => (Ok(()), RecvStatus::Timeout),
            event::BACK | event::LEFT => (Err(UserPresenceError::Declined), RecvStatus::Timeout),
            // A USB client that claims an NFC channel number must not cancel an NFC request
            event::PACKET if packet[0] != crate::NFC_CHANNEL => (
                Err(UserPresenceError::Timeout),
                RecvStatus::Received(UsbEndpoint::MainHid),
            ),
            _ => (Err(UserPresenceError::Timeout), RecvStatus::Timeout),
        })
    }

    fn check_complete(&mut self) {
        link::set_status(link::PROCESSING);
        // An NFC request that shows no screen: any button pressed belongs to the previous screen
        if !self.request.is_silent() {
            event::discard(event::KEYS | event::ARMED);
        }
    }
}

pub struct NoWrite;

impl core::fmt::Write for NoWrite {
    fn write_str(&mut self, _: &str) -> core::fmt::Result {
        Ok(())
    }
}

impl Helper for FlipperEnv {}

impl Env for FlipperEnv {
    type Rng = Self;
    type UserPresence = Self;
    type Persist = Store;
    type KeyStore = Self;
    type Write = NoWrite;
    type Customization = CustomizationImpl;
    type HidConnection = Self;
    type Clock = Self;
    type Crypto = FlipperCrypto;

    fn rng(&mut self) -> &mut Self {
        self
    }
    fn user_presence(&mut self) -> &mut Self {
        self
    }
    fn persist(&mut self) -> &mut Store {
        &mut self.store
    }
    fn key_store(&mut self) -> &mut Self {
        self
    }
    fn clock(&mut self) -> &mut Self {
        self
    }
    fn write(&mut self) -> NoWrite {
        NoWrite
    }
    fn customization(&self) -> &CustomizationImpl {
        &CUSTOMIZATION
    }
    fn hid_connection(&mut self) -> &mut Self {
        self
    }
    fn boots_after_soft_reset(&self) -> bool {
        false
    }

    /// Registration and sign-in over NFC can be approved by anyone nearby. Do not allow them anything irreversible.
    fn approves_by_proximity(&self) -> bool {
        self.request.is_silent()
    }

    fn set_rp_id(&mut self, rp_id: &str) {
        self.request.site = ui::site_text(rp_id);
    }

    /// Called before OpenSK parses a request. Decides what to ask the user, and rejects requests with too many elements.
    fn process_vendor_command(&mut self, bytes: &[u8], channel: Channel) -> Option<Vec<u8>> {
        let (command, parameters) = bytes.split_first()?;
        self.request = Request {
            kind: match command {
                0x01 => Kind::Register,
                0x02 => Kind::SignIn,
                0x07 => Kind::Erase,
                _ => Kind::Select,
            },
            nfc: matches!(channel, Channel::MainHid([crate::NFC_CHANNEL, ..])),
            ..Request::default()
        };
        (count_cbor_items(parameters) > MAX_CBOR_ITEMS)
            .then(|| alloc::vec![Ctap2StatusCode::CTAP2_ERR_LIMIT_EXCEEDED as u8])
    }
}
