//! AES-256-CBC. The computation is left to the hardware (AES1), through the firmware.

use flipperzero_sys as sys;
use opensk::api::crypto::aes256::Aes256;

pub struct HardwareAes256([u32; 8]);

type Process = unsafe extern "C" fn(*const u8, *mut u8, usize) -> bool;

/// AES1 treats the high byte of each word as the first, but `furi_hal_crypto` passes memory as is, so swap beforehand.
/// An array of words also gives the 4-byte alignment that `furi_hal_crypto` requires.
fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut words = [0; N];
    for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    words
}

impl HardwareAes256 {
    /// Checks that AES1 is used correctly (byte order, block chaining, decryption).
    /// If it were wrong, keys saved now would become unreadable once it was fixed.
    pub fn works() -> bool {
        let plain: [u8; 32] = core::array::from_fn(|i| i as u8);
        let (aes, iv) = (Self::new(&plain), plain.last_chunk().unwrap());
        let mut data = plain;
        aes.encrypt_cbc(iv, &mut data);
        // The last block changes if the key, the IV or any earlier block is wrong
        let sealed = u128::from_be_bytes(*data.last_chunk().unwrap());
        aes.decrypt_cbc(iv, &mut data);
        sealed == 0x25c1_83f7_0fdb_4812_cc24_53fa_00b3_d390 && data == plain
    }

    /// AES1 is shared with other threads, which wait between load and unload.
    /// Loading another key in the meantime would block this thread too.
    fn cbc(&self, iv: &[u8; 16], data: &mut [u8], process: Process) {
        let (blocks, rest) = data.as_chunks_mut::<16>();
        let iv = words::<4>(iv);
        let mut ok =
            unsafe { sys::furi_hal_crypto_load_key(self.0.as_ptr().cast(), iv.as_ptr().cast()) };
        for block in blocks {
            let mut buffer = words::<4>(block);
            let pointer = buffer.as_mut_ptr().cast();
            ok = ok && unsafe { process(pointer, pointer, 16) };
            for (bytes, word) in block.as_chunks_mut().0.iter_mut().zip(buffer) {
                *bytes = word.to_be_bytes();
            }
        }
        unsafe { sys::furi_hal_crypto_unload_key() };
        // Continuing would hand unencrypted data to the PC or the SD card
        assert!(ok && rest.is_empty());
    }
}

/// Leaves no key on the stack.
impl Drop for HardwareAes256 {
    fn drop(&mut self) {
        self.0 = [0; 8];
        core::hint::black_box(&mut self.0);
    }
}

impl Aes256 for HardwareAes256 {
    fn new(key: &[u8; 32]) -> Self {
        Self(words(key))
    }

    fn encrypt_cbc(&self, iv: &[u8; 16], plaintext: &mut [u8]) {
        self.cbc(iv, plaintext, sys::furi_hal_crypto_encrypt);
    }

    fn decrypt_cbc(&self, iv: &[u8; 16], ciphertext: &mut [u8]) {
        self.cbc(iv, ciphertext, sys::furi_hal_crypto_decrypt);
    }
}
