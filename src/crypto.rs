//! Connects P-256 key operations to `p256.rs`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::aes::HardwareAes256;
use flipperzero_sys as sys;
use opensk::api::crypto::hmac256::Hmac256 as _;
use opensk::api::crypto::sha256::Sha256 as _;
use opensk::api::crypto::{Crypto, ec_signing, ecdh};
use opensk::api::rng::Rng;
use opensk::ctap::secret::Secret;

use crate::p256::{Machine, is_scalar, reverse};
use crate::sha256::{Hkdf, Hmac, Sha256};

/// Erases the values that called functions left on the stack. If k or its inverse remained,
/// the private key could be computed from it and the signature.
/// Must be larger than the depth that signing uses (if not, test_no_secrets_left in tests/emulate.py fails).
#[inline(never)]
fn clear_stack() {
    core::hint::black_box(&mut [0u32; 192]);
}

pub struct FlipperCrypto;
pub struct P256;

impl Crypto for FlipperCrypto {
    type Aes256 = HardwareAes256;
    type Ecdh = P256;
    type Ecdsa = P256;
    type Sha256 = Sha256;
    type Hmac256 = Hmac;
    type Hkdf256 = Hkdf;
}

/// A number from 1 up to the group order (low byte first) and, if computed in advance, the public key coordinates.
pub struct SecretKey(Secret<[u8; 32]>, Option<[[u8; 32]; 2]>);

/// A key used once, for the next registration. Android waits only about 0.8 s for an NFC reply, so it is made while idle.
static SPARE: AtomicPtr<SecretKey> = AtomicPtr::new(ptr::null_mut());

fn take_spare() -> Option<SecretKey> {
    let spare = SPARE.swap(ptr::null_mut(), Ordering::AcqRel);
    (!spare.is_null()).then(|| *unsafe { Box::from_raw(spare) })
}

/// Makes the next key if there is none (about 0.25 s).
pub fn prepare(rng: &mut impl Rng) {
    if SPARE.load(Ordering::Acquire).is_null() {
        let mut key = SecretKey::generate(rng);
        let mut point = [[0; 32]; 2];
        let [x, y] = &mut point;
        key.public_key().read(x, y);
        key.1 = Some(point);
        SPARE.store(Box::into_raw(Box::new(key)), Ordering::Release);
    }
}

/// Erases a key that was not used.
pub fn clear() {
    take_spare();
}

impl SecretKey {
    #[inline(never)]
    fn generate(rng: &mut impl Rng) -> Self {
        let mut key = Secret::<[u8; 32]>::default();
        while !is_scalar(&key) {
            rng.fill_bytes(&mut *key);
        }
        Self(key, None)
    }

    #[inline(never)]
    fn public_key(&self) -> Point {
        let machine = Machine::new();
        if let Some([x, y]) = &self.1 {
            machine.write(13, x);
            machine.write(14, y);
            return Point(machine);
        }
        let _ = machine.multiply(&self.0); // The base point, so this cannot fail
        machine.keep_point();
        clear_stack();
        Point(machine)
    }
}

/// r13 and r14 are the coordinates. Whether a peer's public key is on the curve is unknown until `diffie_hellman`.
pub struct Point(Machine);

impl Point {
    #[inline(never)]
    fn read(&self, x: &mut [u8; 32], y: &mut [u8; 32]) {
        self.0.read(13, x);
        self.0.read(14, y);
    }
}

impl ecdh::Ecdh for P256 {
    type SecretKey = SecretKey;
    type PublicKey = Point;
    type SharedSecret = Shared;
}

impl ecdh::SecretKey for SecretKey {
    type PublicKey = Point;
    type SharedSecret = Shared;

    fn random(rng: &mut impl Rng) -> Self {
        Self::generate(rng)
    }

    fn public_key(&self) -> Point {
        self.public_key()
    }

    /// `multiply` rejects points that are not on the curve.
    fn diffie_hellman(&self, public_key: &Point) -> Option<Shared> {
        let mut shared = Shared(Secret::default());
        let valid = public_key.0.multiply(&self.0);
        clear_stack();
        valid.then(|| {
            public_key.0.read(0, &mut shared.0);
            shared
        })
    }
}

impl ecdh::PublicKey for Point {
    fn from_coordinates(x: &[u8; 32], y: &[u8; 32]) -> Option<Self> {
        let machine = Machine::new();
        machine.write(13, x);
        machine.write(14, y);
        Some(Self(machine))
    }

    fn to_coordinates(&self, x: &mut [u8; 32], y: &mut [u8; 32]) {
        self.read(x, y);
    }
}

/// The x coordinate of the shared point.
pub struct Shared(Secret<[u8; 32]>);

impl ecdh::SharedSecret for Shared {
    fn raw_secret_bytes(&self, secret: &mut [u8; 32]) {
        *secret = *self.0;
    }
}

/// r0 and r1 are the signature (r, s). Neither is 0.
pub struct Signature(Machine);

impl ec_signing::Ecdsa for P256 {
    type SecretKey = SecretKey;
    type PublicKey = Point;
    type Signature = Signature;
}

impl ec_signing::EcSecretKey for SecretKey {
    type PublicKey = Point;
    type Signature = Signature;

    fn random(rng: &mut impl Rng) -> Result<Self, ec_signing::Error> {
        Ok(take_spare().unwrap_or_else(|| Self::generate(rng)))
    }

    fn public_key(&self) -> Point {
        self.public_key()
    }

    /// k = HMAC(private key, random || hash). Even if the random source breaks, k is not reused for another message.
    fn sign(&self, message: &[u8]) -> Result<Signature, ec_signing::Error> {
        let machine = Machine::new();
        let mut k = Secret::<[u8; 32]>::default();
        let mut data = [0; 64];
        Sha256::digest_mut(message, data.last_chunk_mut().unwrap());
        while !is_scalar(&k) {
            unsafe { sys::furi_hal_random_fill_buf(data.as_mut_ptr(), 32) };
            Hmac::mac(&self.0, &data, &mut k);
        }
        let _ = machine.multiply(&k); // The base point, so this cannot fail
        machine.write(5, data.last_chunk().unwrap());
        let signed = machine.sign(&self.0, &k);
        clear_stack();
        signed
            .then_some(Signature(machine))
            .ok_or(ec_signing::Error)
    }

    fn export(&self) -> Vec<u8> {
        let mut bytes = alloc::vec![0; 32];
        reverse(&self.0, bytes.as_mut_slice().try_into().unwrap());
        bytes
    }

    fn import(bytes: &[u8]) -> Option<Self> {
        let mut key = Secret::default();
        reverse(bytes.try_into().ok()?, &mut key);
        is_scalar(&key).then_some(Self(key, None))
    }
}

impl ec_signing::EcPublicKey for Point {
    type Signature = Signature;

    fn to_coordinates(&self, x: &mut [u8; 32], y: &mut [u8; 32]) {
        self.read(x, y);
    }
}

impl ec_signing::EcSignature for Signature {
    /// SEQUENCE { INTEGER r, INTEGER s }. At most 72 bytes in total, so one length byte is always enough.
    /// Written from the end.
    fn to_der(&self) -> Vec<u8> {
        let mut der = [0u8; 72];
        unsafe {
            let end = der.as_mut_ptr_range().end;
            let mut start = end;
            for index in [1, 0] {
                let next = start;
                start = start.sub(32);
                self.0.read(index, &mut *start.cast());
                while *start == 0 {
                    start = start.add(1);
                }
                // A leading 1 bit would make the number negative, so keep one 0
                start = start.sub(usize::from(*start >> 7) + 2);
                *start = 0x02;
                *start.add(1) = (next.offset_from_unsigned(start) - 2) as u8;
            }
            start = start.sub(2);
            *start = 0x30;
            *start.add(1) = (end.offset_from_unsigned(start) - 2) as u8;
            slice::from_raw_parts(start, end.offset_from_unsigned(start)).to_vec()
        }
    }
}
