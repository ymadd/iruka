//! The screens between requests: home, key list, settings and the result of a request.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use flipperzero_sys as sys;
use opensk::api::key_store::KeyStore;
use opensk::ctap::data_formats::{PublicKeyCredentialSource, PublicKeyCredentialUserEntity};
use opensk::ctap::secret::Secret;
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use opensk::ctap::{CtapState, credential_store, min_pin_length, pin_retries};
use opensk::env::Env;

use crate::art::{self, Art};
use crate::art_u2f;
use crate::env::{FlipperEnv, Kind};
use crate::event;
use crate::nfc::Nfc;
use crate::store::{MAX_PASSKEYS, NFC_OFF, PIN_LOCK};
use crate::ui::{self, Keyboard, Page, Text, name_text, number_text, site_text};
use crate::usb;

const RESULT_MS: u32 = 2000;
const MAX_NAME: usize = 64;
/// The limit in the specification.
const MAX_PIN: usize = 63;
const VERSION: &CStr =
    match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
        Ok(version) => version,
        Err(_) => panic!(),
    };

/// Why the app cannot start.
#[derive(Clone, Copy)]
pub enum Error {
    Storage,
    Key,
    Usb,
}

impl Error {
    pub fn page(self) -> Page {
        let (art, title, first, second) = match self {
            Self::Storage => (
                &art::CARD,
                c"Storage error",
                c"Check the SD card,",
                c"then reopen.",
            ),
            Self::Key => (
                &art::CHIP,
                c"Device key error",
                c"Restart Flipper,",
                c"then try again.",
            ),
            Self::Usb => (
                &art::PLUG,
                c"USB is busy",
                c"Close qFlipper,",
                c"then reopen.",
            ),
        };
        Page::default()
            .title(37, 14, title)
            .art(art, 1, 9)
            .line(37, 28, first)
            .line(37, 39, second)
            .left(c"Exit")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Idle,
    List,
    Detail,
    Delete,
    Rename,
    Settings,
    Erase,
    /// Open the list or the settings while PIN lock is on.
    UnlockList,
    UnlockSettings,
    /// Check the current PIN before changing it.
    CurrentPin,
    NewPin,
    RepeatPin,
}

const SETTINGS: [&CStr; 6] = [
    c"NFC",
    c"PIN",
    c"PIN lock",
    c"Erase all keys",
    c"Keys saved",
    c"Version",
];

pub struct Menu {
    place: Place,
    /// The selected row in the settings.
    item: usize,
    /// The selected row in the list and its key (creation order and storage number). Handling a request can shift the rows.
    row: usize,
    key: Option<(u64, usize)>,
    /// When to stop showing the result.
    result_end: Option<u32>,
    /// The number of keys when the screen was last built.
    count: usize,
    nfc: Option<Nfc>,
    lock: bool,
    keyboard: Option<Keyboard>,
    /// The first of the two PIN entries.
    first_pin: Secret<[u8]>,
    /// The current PIN was verified.
    verified: bool,
    /// Turn PIN lock on once the PIN is set.
    lock_next: bool,
}

/// The typed text. The rest is filled with 0.
fn typed(text: &[u8]) -> &[u8] {
    text.split(|byte| *byte == 0).next().unwrap_or_default()
}

/// Newest first.
fn keys(env: &mut FlipperEnv) -> Vec<(u64, usize)> {
    let mut keys = Vec::new();
    for summary in env.persist().passkeys() {
        let key = (summary.creation_order, summary.key.into());
        // At most 64 items. Smaller than pulling in the standard sort
        let row = keys.iter().take_while(|other| **other > key).count();
        keys.insert(row, key);
    }
    keys
}

/// If there is no name, use the display name given by the site.
fn name(credential: &PublicKeyCredentialSource) -> &str {
    let name = credential.user_name.as_ref();
    name.or(credential.user_display_name.as_ref())
        .map_or("", String::as_str)
}

fn on_off(on: bool) -> &'static CStr {
    if on { c"On" } else { c"Off" }
}

impl Menu {
    pub fn open(env: &mut FlipperEnv) -> CtapResult<Self> {
        Ok(Self {
            place: Place::Idle,
            item: 0,
            row: 0,
            key: None,
            result_end: None,
            count: 0,
            nfc: (!env.persist().flag(NFC_OFF)?).then(Nfc::open),
            lock: env.persist().flag(PIN_LOCK)?,
            keyboard: None,
            first_pin: Secret::new(0),
            verified: false,
            lock_next: false,
        })
    }

    /// The time until the result screen is cleared.
    pub fn timeout(&self) -> Option<u32> {
        let now = unsafe { sys::furi_get_tick() };
        // 0 means "return without waiting". Negative means the time has passed
        self.result_end
            .map(|end| (end.wrapping_sub(now) as i32).max(0) as u32)
    }

    fn result(&mut self, good: bool, title: &'static CStr, page: Page) {
        // Move up to make room for any text shown with it
        let y = if page.is_empty() { 16 } else { 8 };
        let art = if good { &art::CHECK } else { &art::CROSS };
        ui::show(page.title(44, y + 20, title).art(art, 4, y));
        self.result_end = Some(unsafe { sys::furi_get_tick() }.wrapping_add(RESULT_MS));
    }

    fn note(&mut self, title: &'static CStr, note: impl Into<Text>) {
        self.result(false, title, Page::default().center(56, note));
    }

    fn site_result(&mut self, good: bool, title: &'static CStr, site: Text) {
        self.result(good, title, Page::default().site(None, 56, 124, site));
    }

    /// A request finished. `status` is the start of the response, or `None` if it did not reach the peer.
    pub fn finish(&mut self, env: &mut FlipperEnv, status: Option<u8>) {
        let request = env.take_request();
        if !request.asked {
            // For example, when a key was deleted from the PC
            if self.result_end.is_none() && self.count != env.persist().passkeys().len() {
                self.show(env);
            }
            return;
        }
        const OK: u8 = Ctap2StatusCode::CTAP2_OK as u8;
        const EXCLUDED: u8 = Ctap2StatusCode::CTAP2_ERR_CREDENTIAL_EXCLUDED as u8;
        const DENIED: u8 = Ctap2StatusCode::CTAP2_ERR_OPERATION_DENIED as u8;
        const TIMED_OUT: u8 = Ctap2StatusCode::CTAP2_ERR_USER_ACTION_TIMEOUT as u8;
        const CANCELED: u8 = Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL as u8;
        match (status.unwrap_or(CANCELED), request.kind) {
            (OK, Kind::Register) => {
                self.site_result(true, c"Registered", request.site);
            }
            (OK, Kind::SignIn) => {
                self.site_result(true, c"Signed in", request.site);
            }
            (OK, Kind::Erase) => self.erased(Place::Idle),
            (EXCLUDED, _) => {
                self.site_result(false, c"Already added", request.site);
            }
            (DENIED, _) => {
                self.result(false, c"Denied", Page::default());
            }
            (TIMED_OUT, _) => {
                self.result(false, c"Timed out", Page::default());
            }
            (CANCELED, _) => {
                self.result(false, c"Canceled", Page::default());
            }
            _ => self.show(env),
        }
    }

    fn erased(&mut self, place: Place) {
        self.go(place);
        self.lock = false;
        self.result(true, c"All erased", Page::default());
    }

    /// Decides which screen comes next.
    fn go(&mut self, place: Place) {
        self.keyboard = None;
        self.place = place;
    }

    /// Shows the screen for the current place.
    pub fn show(&mut self, env: &mut FlipperEnv) {
        self.result_end = None;
        if self.try_show(env).is_err() {
            self.storage_error();
        }
    }

    fn storage_error(&mut self) {
        self.go(Place::Idle);
        self.note(c"Storage error", c"Check the SD card");
    }

    fn try_show(&mut self, env: &mut FlipperEnv) -> CtapResult<()> {
        let keys = keys(env);
        self.count = keys.len();
        match keys.iter().position(|key| Some(*key) == self.key) {
            Some(row) => self.row = row,
            None => {
                // The open key was deleted or replaced
                if matches!(self.place, Place::Detail | Place::Delete | Place::Rename) {
                    self.go(Place::List);
                }
                self.row = self.row.min(keys.len().saturating_sub(1));
                self.key = keys.get(self.row).copied();
            }
        }
        let page = match self.place {
            Place::Idle => self.idle_page(),
            Place::List => self.list_page(env, &keys)?,
            Place::Detail => {
                let credential = self.credential(env)?;
                Page::default()
                    .site(Some(4), 14, 120, site_text(&credential.rp_id))
                    .name(4, 29, 120, name_text(name(&credential)))
                    .line(4, 42, self.position(credential.is_split()))
                    .left(c"Delete")
                    .right(c"Rename")
            }
            Place::Delete => {
                let credential = self.credential(env)?;
                Page::danger(c"Delete key?")
                    .name(40, 27, 86, name_text(name(&credential)))
                    .site(None, 45, 124, site_text(&credential.rp_id))
            }
            Place::Settings => self.settings_page(env)?,
            Place::Erase => Page::danger(c"Erase ALL?")
                .line(40, 27, c"Keys and PIN")
                .center(45, c"Every site will stop working"),
            _ => return self.show_keyboard(env),
        };
        // An OK held since the previous screen must not delete
        event::discard(event::ARMED | event::HOLD);
        ui::show(page);
        Ok(())
    }

    fn show_keyboard(&mut self, env: &mut FlipperEnv) -> CtapResult<()> {
        if let Some(keyboard) = &self.keyboard {
            keyboard.show();
            return Ok(());
        }
        let header = match self.place {
            Place::Rename => {
                let credential = self.credential(env)?;
                let header = c"Name for this key".into();
                self.keyboard = Some(Keyboard::open(header, name(&credential), MAX_NAME));
                return Ok(());
            }
            Place::UnlockList | Place::UnlockSettings => c"Enter PIN".into(),
            Place::CurrentPin => c"Current PIN".into(),
            Place::RepeatPin => c"New PIN again".into(),
            _ => number_text(c"New PIN (%u or more)", min_pin_length(env)?.into(), 0),
        };
        self.keyboard = Some(Keyboard::open(header, "", MAX_PIN));
        Ok(())
    }

    fn position(&self, is_split: bool) -> Text {
        // The private key can only be read together with the key file on the PC
        let form = if is_split {
            c"%u/%u  Needs PC file"
        } else {
            c"Key %u of %u"
        };
        number_text(form, self.row as u32 + 1, self.count as u32)
    }

    fn credential(
        &self,
        env: &mut FlipperEnv,
    ) -> CtapResult<alloc::boxed::Box<PublicKeyCredentialSource>> {
        let (_, key) = self.key.ok_or(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)?;
        credential_store::get_credential(env, key)
    }

    fn idle_page(&self) -> Page {
        let (art, text): (&'static Art, _) = match (usb::connected(), self.nfc.is_some()) {
            (true, true) => (&art_u2f::CONNECTED, c"Ready: USB / NFC"),
            (true, false) => (&art_u2f::CONNECTED, c"Ready: USB"),
            (false, true) => (&art_u2f::CONNECT_ME, c"Connect USB or tap NFC"),
            (false, false) => (&art_u2f::CONNECT_ME, c"Connect USB"),
        };
        Page::default()
            .center(10, text)
            .art(&art_u2f::DRIVE, 8, 14)
            .art(art, 22, 15)
            .left(number_text(c"Keys %u", self.count as u32, 0))
            .right(c"Settings")
    }

    fn list_page(&self, env: &mut FlipperEnv, keys: &[(u64, usize)]) -> CtapResult<Page> {
        let mut page = Page::default();
        if keys.is_empty() {
            return Ok(page
                .title(44, 30, c"No keys yet")
                .art(&art::KEY, 4, 16)
                .line(44, 43, c"Register on a site"));
        }
        let top = self.row.saturating_sub(1).min(keys.len().saturating_sub(3));
        // Only the visible rows are read from the SD card
        for (i, (_, key)) in keys.iter().enumerate().skip(top).take(3) {
            let credential = credential_store::get_credential(env, *key)?;
            let y = (i - top) as u8 * 21;
            if i == self.row {
                page = page.bar(y, 21);
            }
            page = page
                .site(Some(5), y + 9, 113, site_text(&credential.rp_id))
                .name(5, y + 18, 113, name_text(name(&credential)));
            if i == self.row {
                page = page.selected();
            }
        }
        Ok(page.scroll(self.row, keys.len()))
    }

    /// Same layout as variable_item_list.c.
    fn settings_page(&self, env: &mut FlipperEnv) -> CtapResult<Page> {
        let has_pin = env.key_store().has_pin()?;
        let switches = [Some(self.nfc.is_some()), None, Some(self.lock && has_pin)];
        let mut page = Page::default();
        let top = self.item.saturating_sub(2).min(SETTINGS.len() - 4);
        for (i, label) in SETTINGS.iter().enumerate().skip(top).take(4) {
            let y = (i - top) as u8 * 16;
            let switch = switches.get(i).copied().flatten();
            let value = match (i, switch) {
                (_, Some(on)) => on_off(on).into(),
                (1, _) if has_pin => c"Change".into(),
                (1, _) => c"Set".into(),
                (4, _) => number_text(c"%u / %u", self.count as u32, MAX_PASSKEYS as u32),
                (5, _) => VERSION.into(),
                _ => c"".into(),
            };
            if i == self.item {
                page = page.bar(y + 1, 14);
            }
            page = page.line(6, y + 12, *label).value(95, y + 12, value);
            page = match switch {
                Some(true) => page.line(73, y + 12, c"<"),
                Some(false) => page.line(115, y + 12, c">"),
                None => page,
            };
            if i == self.item {
                page = page.selected();
            }
        }
        Ok(page.scroll(self.item, SETTINGS.len()))
    }

    /// Handles a button, or USB being plugged in or out. Returns `true` to close the app.
    pub fn handle(
        &mut self,
        event: u32,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> bool {
        if event == event::LINK {
            if self.place == Place::Idle && self.result_end.is_none() {
                self.show(env);
            }
            return false;
        }
        if self.result_end.is_some() {
            // It closes on the press, so the long press of the same action never arrives
            self.show(env);
            return false;
        }
        if self.place == Place::Idle && event == event::BACK {
            return true;
        }
        match self.act(event, env, state) {
            Ok(true) => self.show(env),
            Ok(false) => {}
            Err(_) => self.storage_error(),
        }
        false
    }

    /// Returns `true` to rebuild the screen.
    fn act(
        &mut self,
        event: u32,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> CtapResult<bool> {
        let place = match (self.place, event) {
            (Place::Idle, event::LEFT | event::OK) => {
                (self.row, self.key) = (0, None);
                return self.unlock(Place::List, env, state);
            }
            (Place::Idle, event::RIGHT) => {
                self.item = 0;
                return self.unlock(Place::Settings, env, state);
            }
            (Place::List | Place::Settings | Place::UnlockList, event::BACK)
            | (Place::UnlockSettings, event::BACK) => Place::Idle,
            (Place::List, event::UP | event::DOWN) if self.count > 0 => {
                let step = if event == event::UP {
                    self.count - 1
                } else {
                    1
                };
                self.row = (self.row + step) % self.count;
                self.key = keys(env).get(self.row).copied();
                Place::List
            }
            (Place::List, event::OK) if self.count > 0 => Place::Detail,
            (Place::Detail, event::BACK) => Place::List,
            (Place::Detail, event::LEFT) => Place::Delete,
            (Place::Detail, event::RIGHT) => Place::Rename,
            (Place::Delete, event::BACK | event::LEFT) | (Place::Rename, event::BACK) => {
                Place::Detail
            }
            (Place::Delete, event::HOLD) => {
                let credential = self.credential(env)?;
                // If the PC is still reading a list, its numbering would shift
                state.forget_command();
                credential_store::delete_credential(env, &credential.credential_id)?;
                self.go(Place::List);
                self.site_result(true, c"Deleted", site_text(&credential.rp_id));
                return Ok(false);
            }
            (Place::Settings, event::UP | event::DOWN) => {
                let step = if event == event::UP {
                    SETTINGS.len() - 1
                } else {
                    1
                };
                self.item = (self.item + step) % SETTINGS.len();
                Place::Settings
            }
            (Place::Settings, event::LEFT | event::RIGHT | event::OK) => {
                return self.change(event, env, state);
            }
            (Place::Erase, event::HOLD) => {
                state.reset(env)?;
                self.erased(Place::Settings);
                return Ok(false);
            }
            (Place::Erase, event::BACK | event::LEFT)
            | (Place::CurrentPin | Place::NewPin | Place::RepeatPin, event::BACK) => {
                Place::Settings
            }
            (_, event::TYPED) => return self.save(env, state),
            _ => return Ok(false),
        };
        self.go(place);
        Ok(true)
    }

    fn unlock(
        &mut self,
        place: Place,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> CtapResult<bool> {
        self.go(match place {
            _ if !self.lock || !env.key_store().has_pin()? => place,
            Place::List => Place::UnlockList,
            _ => Place::UnlockSettings,
        });
        self.check_retries(env, state)
    }

    /// Before going to the PIN screen, checks whether attempts are left.
    fn check_retries(
        &mut self,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> CtapResult<bool> {
        if matches!(
            self.place,
            Place::UnlockList | Place::UnlockSettings | Place::CurrentPin
        ) && state.client_pin().check_pin_retries(env).is_err()
        {
            self.blocked(env)?;
            return Ok(false);
        }
        Ok(true)
    }

    fn blocked(&mut self, env: &mut FlipperEnv) -> CtapResult<()> {
        let note = match pin_retries(env)? {
            0 => c"Erase to use a PIN again",
            _ => c"Reopen the app",
        };
        self.go(Place::Idle);
        self.note(c"PIN blocked", note);
        Ok(())
    }

    fn change(
        &mut self,
        event: u32,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> CtapResult<bool> {
        let has_pin = env.key_store().has_pin()?;
        let turn = |on: bool| match event {
            event::LEFT => false,
            event::RIGHT => true,
            _ => !on,
        };
        match self.item {
            0 => {
                let on = turn(self.nfc.is_some());
                env.persist().set_flag(NFC_OFF, !on)?;
                if on != self.nfc.is_some() {
                    self.nfc = on.then(Nfc::open);
                }
            }
            2 => {
                let on = turn(self.lock && has_pin);
                if on && !has_pin {
                    return self.choose_pin(true, env, state);
                }
                env.persist().set_flag(PIN_LOCK, on)?;
                self.lock = on;
            }
            1 if event == event::OK => return self.choose_pin(false, env, state),
            3 if event == event::OK => self.go(Place::Erase),
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn choose_pin(
        &mut self,
        lock_next: bool,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> CtapResult<bool> {
        self.lock_next = lock_next;
        self.verified = false;
        self.go(if env.key_store().has_pin()? {
            Place::CurrentPin
        } else {
            Place::NewPin
        });
        self.check_retries(env, state)
    }

    /// Save was pressed on the keyboard.
    fn save(
        &mut self,
        env: &mut FlipperEnv,
        state: &mut CtapState<FlipperEnv>,
    ) -> CtapResult<bool> {
        let Some(keyboard) = self.keyboard.take() else {
            return Ok(false);
        };
        let input = keyboard.finish();
        let text = typed(&input);
        let next = match self.place {
            Place::Rename => {
                self.place = Place::Detail;
                // Empty or only spaces: leave the name unchanged
                let Some(name) = String::from_utf8(text.to_vec())
                    .ok()
                    .filter(|name| name.bytes().any(|byte| byte != b' '))
                else {
                    return Ok(true);
                };
                let credential = self.credential(env)?;
                state.forget_command();
                let user = PublicKeyCredentialUserEntity {
                    user_id: credential.user_handle,
                    user_name: Some(name),
                    user_display_name: credential.user_display_name,
                    user_icon: credential.user_icon,
                };
                credential_store::update_credential(env, &credential.credential_id, user)?;
                self.site_result(true, c"Name saved", site_text(&credential.rp_id));
                return Ok(false);
            }
            Place::NewPin => {
                let min = min_pin_length(env)?;
                if text.len() < min.into() {
                    self.note(c"Too short", number_text(c"Use %u or more", min.into(), 0));
                    return Ok(false);
                }
                self.first_pin = input;
                Place::RepeatPin
            }
            Place::RepeatPin => {
                let first = core::mem::replace(&mut self.first_pin, Secret::new(0));
                if typed(&first) != text {
                    self.place = Place::NewPin;
                    self.note(c"PINs differ", c"Start over");
                    return Ok(false);
                }
                // If a PIN was set from the PC while typing, that PIN must be verified first
                if env.key_store().has_pin()? && !self.verified {
                    return self.choose_pin(self.lock_next, env, state);
                }
                state.client_pin().set_local_pin(env, text)?;
                state.forget_command();
                if self.lock_next {
                    env.persist().set_flag(PIN_LOCK, true)?;
                    self.lock = true;
                }
                self.place = Place::Settings;
                self.result(true, c"PIN saved", Page::default());
                return Ok(false);
            }
            place => {
                match state.client_pin().verify_local_pin(env, text) {
                    Ok(()) => {}
                    Err(Ctap2StatusCode::CTAP2_ERR_PIN_INVALID) => {
                        let left = pin_retries(env)?.into();
                        let form = if left == 1 {
                            c"%u try left"
                        } else {
                            c"%u tries left"
                        };
                        self.note(c"Wrong PIN", number_text(form, left, 0));
                        return Ok(false);
                    }
                    Err(
                        Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED
                        | Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED,
                    ) => {
                        self.blocked(env)?;
                        return Ok(false);
                    }
                    Err(error) => return Err(error),
                }
                match place {
                    Place::UnlockList => Place::List,
                    Place::UnlockSettings => Place::Settings,
                    _ => {
                        self.verified = true;
                        Place::NewPin
                    }
                }
            }
        };
        self.place = next;
        Ok(true)
    }
}
