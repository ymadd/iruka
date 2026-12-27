//! A test-only app that checks the cryptographic building blocks against known answers.
//! Run by `test_known_answers` in `emulate.py`.
#![no_main]
#![no_std]

extern crate alloc;

#[path = "../src/aes.rs"]
#[allow(dead_code)]
mod aes;
#[path = "../src/crypto.rs"]
#[allow(dead_code)]
mod crypto;
#[path = "../src/p256.rs"]
mod p256;
#[path = "../src/rt.rs"]
mod rt;
#[path = "../src/sha256.rs"]
mod sha256;

use opensk::api::crypto::aes256::Aes256;
use opensk::api::crypto::ec_signing::{EcSecretKey, EcSignature};
use opensk::api::crypto::hkdf256::Hkdf256;
use opensk::api::crypto::hmac256::Hmac256;
use opensk::api::crypto::sha256::Sha256;

/// Processes the jobs in order and writes the results back to `output` and `data`.
#[repr(C)]
struct Request {
    operation: u32,
    key: [u8; 32],
    iv: [u8; 16],
    output: [u8; 80],
    /// The length of the HKDF info, which is at the end of `data`
    info: u32,
    len: u32,
}

fn main(argument: *mut u8) -> i32 {
    let mut next = argument;
    loop {
        let request = unsafe { &mut *next.cast::<Request>() };
        let start = unsafe { next.add(size_of::<Request>()) };
        let len = request.len as usize;
        let data = unsafe { core::slice::from_raw_parts_mut(start, len) };
        let output = request.output.first_chunk_mut().unwrap();
        match request.operation {
            0 => return 0,
            1 => {
                // Also checks that the result does not depend on how the input is split
                let mut hasher: sha256::Sha256 = Sha256::new();
                for part in data.chunks(37) {
                    hasher.update(part);
                }
                hasher.finalize(output);
                assert!(*output == sha256::Sha256::digest(data));
            }
            2 => {
                sha256::Hmac::mac(&request.key, data, output);
                assert!(sha256::Hmac::verify(&request.key, data, output));
                let mut wrong = *output;
                wrong[31] ^= 1;
                assert!(!sha256::Hmac::verify(&request.key, data, &wrong));
            }
            3 => {
                let (ikm, info) = data.split_at(len - request.info as usize);
                sha256::Hkdf::hkdf_256(ikm, &request.key, info, output);
            }
            4 => aes::HardwareAes256::new(&request.key).encrypt_cbc(&request.iv, data),
            5 => aes::HardwareAes256::new(&request.key).decrypt_cbc(&request.iv, data),
            _ => {
                let key =
                    <crypto::P256 as opensk::api::crypto::ec_signing::Ecdsa>::SecretKey::import(
                        &request.key,
                    );
                let signature = key.unwrap().sign(data).ok().unwrap().to_der();
                request.output[..signature.len()].copy_from_slice(&signature);
            }
        }
        next = unsafe { start.add(len.next_multiple_of(4)) };
    }
}
