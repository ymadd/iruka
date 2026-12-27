//! Storage on the SD card. Values are encrypted with a key derived from the device's unique key, and tampering is detected.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::CStr;

use crate::aes::HardwareAes256;
use flipperzero_sys as sys;
use opensk::api::crypto::aes256::Aes256;
use opensk::api::crypto::hkdf256::Hkdf256;
use opensk::api::crypto::hmac256::Hmac256;
use opensk::api::persist::keys::{CREDENTIALS, KEY_STORE, LARGE_BLOB_SHARDS, RESET_COMPLETION};
use opensk::api::persist::{CredentialSummary, Persist, PersistIter};
use opensk::ctap::secret::Secret;
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};

use crate::menu::Error;
use crate::sha256::{Hkdf, Hmac, hmac};

const DIR: &CStr = c"/ext/apps_data/iruka";
/// How many passkeys can be stored. OpenSK takes the lowest free number, so numbers stay below this too.
pub const MAX_PASSKEYS: usize = 64;
/// A setting that is on if an empty value exists. Erasing everything keeps numbers below 20 and removes
/// those from `LARGE_BLOB_SHARDS` up.
pub const NFC_OFF: usize = 19;
pub const PIN_LOCK: usize = 2010;
const MAX_SEALED_LEN: usize = 16 + 1024 + 32;
/// FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT in the firmware (missing from the Rust bindings).
const DEVICE_KEY_SLOT: u8 = 11;
const HARDWARE_ERROR: Ctap2StatusCode = Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE;

pub struct Store {
    storage: *mut sys::Storage,
    encryption: Secret<[u8; 32]>,
    authentication: Secret<[u8; 32]>,
    /// A reset failed partway. The next start erases the rest, so anything written before then would be lost too.
    resetting: bool,
    /// The passkey index. Reading one item from the SD card takes up to about 10 ms,
    /// and reading all of them every time would exceed the NFC time limit.
    index: Vec<CredentialSummary>,
}

struct File(*mut sys::File);

impl Drop for File {
    fn drop(&mut self) {
        unsafe { sys::storage_file_free(self.0) };
    }
}

/// Each key is kept in two files: the main copy, and a backup in case power is lost during a write.
#[derive(Clone, Copy)]
enum Copy {
    Main = 0,
    Backup = b'~' as isize,
}

fn path(key: usize, copy: Copy) -> [u8; 37] {
    let mut path = [0; 37];
    unsafe {
        sys::__wrap_snprintf(
            path.as_mut_ptr().cast(),
            path.len(),
            c"%s/%04x%c".as_ptr(),
            DIR.as_ptr(),
            key,
            copy as u32,
        )
    };
    path
}

/// Encrypts a fixed value with the device's unique key (slot 11), giving a value only this device can produce.
fn device_secret() -> Option<Secret<[u8; 32]>> {
    #[repr(align(4))]
    struct Block([u8; 32]);
    let mut block = Block(*b"iruka passkey device secret v1\0\0");
    let iv = [0u32; 4];
    let slot = DEVICE_KEY_SLOT;
    unsafe {
        // If the Bluetooth core is not running, the firmware returns without releasing a mutex, and the next call hangs
        if !sys::furi_hal_bt_is_alive()
            || !sys::furi_hal_crypto_enclave_ensure_key(slot)
            || !sys::furi_hal_crypto_enclave_load_key(slot, iv.as_ptr().cast())
        {
            return None;
        }
        let pointer = block.0.as_mut_ptr();
        let ok = sys::furi_hal_crypto_encrypt(pointer, pointer, 32);
        (sys::furi_hal_crypto_enclave_unload_key(slot) && ok)
            .then(|| Secret::from_exposed_secret(block.0))
    }
}

impl Store {
    pub fn open() -> Result<Self, Error> {
        let secret = device_secret()
            .filter(|_| HardwareAes256::works())
            .ok_or(Error::Key)?;
        let mut encryption: Secret<[u8; 32]> = Secret::default();
        let mut authentication: Secret<[u8; 32]> = Secret::default();
        Hkdf::hkdf_empty_salt_256(&secret[..], b"encryption", &mut encryption);
        Hkdf::hkdf_empty_salt_256(&secret[..], b"authentication", &mut authentication);
        let storage = unsafe { sys::furi_record_open(c"storage".as_ptr()).cast() };
        let mut store = Self {
            storage,
            encryption,
            authentication,
            resetting: false,
            index: Vec::new(),
        };
        unsafe {
            sys::storage_simply_mkdir(storage, c"/ext/apps_data".as_ptr());
            sys::storage_simply_mkdir(storage, DIR.as_ptr());
        }
        store.recover().map_err(|_| Error::Storage)?;
        Ok(store)
    }

    /// Finishes an interrupted reset. Checks that everything can be read, restores keys whose main copy is lost from the backup,
    /// and removes keys whose write never completed. Also builds the passkey index.
    fn recover(&mut self) -> CtapResult<()> {
        // shortcut: OpenSK calls init again at startup, and the whole device halts if that fails.
        // It only happens if the SD card is removed right after this. Preventing it requires a change to OpenSK.
        self.init()?;
        for key in self.keys()? {
            let value = self.repair(key)?;
            if CREDENTIALS.contains(&key)
                && let Some(value) = value
            {
                let summary = CredentialSummary::new(key, &value).ok_or(HARDWARE_ERROR)?;
                self.index.push(summary);
            }
        }
        Ok(())
    }

    /// Returns the value. First restores a lost main copy from the backup, or removes leftover files if there is no value.
    fn repair(&mut self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        if let Ok(Some(value)) = self.read(key, Copy::Main) {
            return Ok(Some(value));
        }
        let value = self.find(key)?;
        match &value {
            Some(value) => self.write(key, Copy::Main, &self.seal(key, value))?,
            None => self.remove(key)?,
        }
        Ok(value)
    }

    fn read(&self, key: usize, copy: Copy) -> CtapResult<Option<Vec<u8>>> {
        let path = path(key, copy);
        let file = File(unsafe { sys::storage_file_alloc(self.storage) });
        unsafe {
            if !sys::storage_file_open(
                file.0,
                path.as_ptr().cast(),
                sys::FSAM_READ,
                sys::FSOM_OPEN_EXISTING,
            ) {
                return match sys::storage_file_get_error(file.0) {
                    sys::FSE_NOT_EXIST => Ok(None),
                    _ => Err(HARDWARE_ERROR),
                };
            }
            // Anything over the limit is not read, and tamper detection rejects it
            let mut sealed = alloc::vec![0; 2 + MAX_SEALED_LEN];
            sealed[..2].copy_from_slice(&(key as u16).to_be_bytes());
            let len =
                sys::storage_file_read(file.0, sealed[2..].as_mut_ptr().cast(), MAX_SEALED_LEN);
            sealed.truncate(2 + len);
            self.unseal(sealed).map(Some).ok_or(HARDWARE_ERROR)
        }
    }

    fn write(&mut self, key: usize, copy: Copy, sealed: &[u8]) -> CtapResult<()> {
        let sealed = &sealed[2..];
        let path = path(key, copy);
        let file = File(unsafe { sys::storage_file_alloc(self.storage) });
        let ok = unsafe {
            sys::storage_file_open(
                file.0,
                path.as_ptr().cast(),
                sys::FSAM_WRITE,
                sys::FSOM_CREATE_ALWAYS,
            ) && sys::storage_file_write(file.0, sealed.as_ptr().cast(), sealed.len())
                == sealed.len()
                && sys::storage_file_sync(file.0)
        };
        ok.then_some(()).ok_or(HARDWARE_ERROR)
    }

    /// key number (2) || IV (16) || AES-256-CBC(value + PKCS#7) || HMAC(everything before)
    ///
    /// The file holds all but the key number. Authenticating that number too detects swapped files.
    fn seal(&self, key: usize, value: &[u8]) -> Vec<u8> {
        let padding = 16 - value.len() % 16;
        let mut sealed = Vec::with_capacity(18 + value.len() + padding + 32);
        let mut iv = [0; 16];
        unsafe { sys::furi_hal_random_fill_buf(iv.as_mut_ptr(), 16) };
        sealed.extend_from_slice(&(key as u16).to_be_bytes());
        sealed.extend_from_slice(&iv);
        sealed.extend_from_slice(value);
        sealed.resize(18 + value.len() + padding, padding as u8);
        HardwareAes256::new(&self.encryption).encrypt_cbc(&iv, &mut sealed[18..]);
        let mac = hmac(&self.authentication, &[&sealed]);
        sealed.extend_from_slice(&mac);
        sealed
    }

    fn unseal(&self, mut sealed: Vec<u8>) -> Option<Vec<u8>> {
        let (body, mac) = sealed.split_last_chunk_mut::<32>()?;
        if body.len() < 34 || body.len() % 16 != 2 || !Hmac::verify(&self.authentication, body, mac)
        {
            return None;
        }
        let (iv, value) = body[2..].split_first_chunk_mut::<16>()?;
        HardwareAes256::new(&self.encryption).decrypt_cbc(iv, value);
        let padding = *value.last()? as usize;
        Some(value[..value.len().checked_sub(padding)?].to_vec())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        unsafe { sys::furi_record_close(c"storage".as_ptr()) };
    }
}

impl Persist for Store {
    /// Uses the backup if the main copy is missing or broken.
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        crate::usb::keepalive();
        // The next start erases the secret behind non-passkey keys, so do not let any be made with it
        if self.resetting && key == KEY_STORE {
            return Err(HARDWARE_ERROR);
        }
        match self.read(key, Copy::Main) {
            Ok(Some(value)) => Ok(Some(value)),
            main => match self.read(key, Copy::Backup) {
                Ok(Some(value)) => Ok(Some(value)),
                _ => main,
            },
        }
    }

    /// Only rewrites a file while the other is known to be good, so one is good wherever this stops.
    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        if self.resetting && key != RESET_COMPLETION {
            return Err(HARDWARE_ERROR);
        }
        let old = self.repair(key)?;
        // The SD card was swapped after startup, or the listing at startup was cut short.
        // Writing would destroy a key we do not know about
        if CREDENTIALS.contains(&key)
            && old.is_some() != self.index.iter().any(|s| usize::from(s.key) == key)
        {
            self.update_index(key, old.as_deref());
            return Err(HARDWARE_ERROR);
        }
        let sealed = self.seal(key, value);
        for (copy, undo) in [
            (Copy::Backup, &[Copy::Backup][..]),
            (Copy::Main, &[Copy::Main, Copy::Backup]),
        ] {
            if let Err(error) = self.write(key, copy, &sealed) {
                // The PC is told this failed, so restore the old value to keep the new one from taking effect later
                let _ = match old {
                    Some(old) => {
                        let old = self.seal(key, &old);
                        undo.iter()
                            .try_for_each(|copy| self.write(key, *copy, &old))
                    }
                    None => self.remove(key),
                };
                // If restoring failed, the new value remains
                if let Ok(value) = self.find(key) {
                    self.update_index(key, value.as_deref());
                }
                return Err(error);
            }
        }
        self.update_index(key, Some(value));
        Ok(())
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        for copy in [Copy::Main, Copy::Backup] {
            match unsafe {
                sys::storage_common_remove(self.storage, path(key, copy).as_ptr().cast())
            } {
                sys::FSE_OK | sys::FSE_NOT_EXIST => {}
                _ => return Err(HARDWARE_ERROR),
            }
        }
        self.update_index(key, None);
        Ok(())
    }

    fn credential_summaries(&self) -> CtapResult<Vec<CredentialSummary>> {
        Ok(self.index.clone())
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        Ok(Box::new(self.keys()?.into_iter().map(Ok)))
    }

    /// The firmware can report a failed SD read as the end of a listing,
    /// so this erases every number that could be in use instead of relying on the listing.
    fn reset(&mut self) -> CtapResult<()> {
        self.resetting = true;
        self.insert(RESET_COMPLETION, &[])?;
        let passkeys = CREDENTIALS.start..CREDENTIALS.start + MAX_PASSKEYS;
        for key in passkeys.chain(LARGE_BLOB_SHARDS.start..2048) {
            crate::usb::keepalive();
            self.remove(key)?;
        }
        self.remove(RESET_COMPLETION)?;
        self.resetting = false;
        Ok(())
    }
}

impl Store {
    pub fn passkeys(&self) -> &[CredentialSummary] {
        &self.index
    }

    pub fn flag(&self, key: usize) -> CtapResult<bool> {
        Ok(self.find(key)?.is_some())
    }

    pub fn set_flag(&mut self, key: usize, on: bool) -> CtapResult<()> {
        if on {
            self.insert(key, &[])
        } else {
            self.remove(key)
        }
    }

    /// Matches the index to the value on the SD card.
    fn update_index(&mut self, key: usize, value: Option<&[u8]>) {
        self.index.retain(|s| usize::from(s.key) != key);
        if CREDENTIALS.contains(&key) {
            self.index
                .extend(value.and_then(|value| CredentialSummary::new(key, value)));
        }
    }

    fn keys(&self) -> CtapResult<Vec<usize>> {
        let dir = File(unsafe { sys::storage_file_alloc(self.storage) });
        let mut keys = Vec::new();
        unsafe {
            if !sys::storage_dir_open(dir.0, DIR.as_ptr()) {
                return Err(HARDWARE_ERROR);
            }
            let mut name = [0u8; 16];
            while sys::storage_dir_read(dir.0, core::ptr::null_mut(), name.as_mut_ptr().cast(), 16)
            {
                if (name[4] == 0 || name[4..6] == *b"~\0")
                    && let Some(key) = name[..4].iter().try_fold(0, |key, digit| {
                        Some(key << 4 | char::from(*digit).to_digit(16)? as usize)
                    })
                    && !keys.contains(&key)
                {
                    keys.push(key);
                }
            }
            // A failed read also gives false
            let end = sys::storage_file_get_error(dir.0);
            sys::storage_dir_close(dir.0);
            if end != sys::FSE_NOT_EXIST {
                return Err(HARDWARE_ERROR);
            }
        }
        Ok(keys)
    }
}
