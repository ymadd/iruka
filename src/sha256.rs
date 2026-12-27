//! SHA-256, and HMAC and HKDF built on it (FIPS 180-4, RFC 2104, RFC 5869).

use opensk::api::crypto::hkdf256::Hkdf256;
use opensk::api::crypto::hmac256::Hmac256;
use opensk::api::crypto::sha256;

#[rustfmt::skip]
const INITIAL: [u32; 8] = [
    0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
];

#[rustfmt::skip]
static ROUND: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

pub struct Sha256 {
    state: [u32; 8],
    /// The block being processed. `compress` also uses it as its workspace.
    block: [u32; 16],
    /// shortcut: overflows at 4 GB. This app handles a few KB at most.
    len: u32,
}

impl Sha256 {
    /// After four rotations of the words no old value remains, so `block` need not be erased.
    fn push(&mut self, byte: u8) {
        let word = &mut self.block[self.len as usize / 4 % 16];
        *word = *word << 8 | u32::from(byte);
        self.len += 1;
        if self.len.is_multiple_of(64) {
            self.compress();
        }
    }

    fn compress(&mut self) {
        let w = &mut self.block;
        let mut v = self.state;
        for (i, k) in ROUND.iter().enumerate() {
            let (w1, w9, w14) = (w[(i + 1) % 16], w[(i + 9) % 16], w[(i + 14) % 16]);
            let word = w[i % 16];
            let [a, b, c, d, e, f, g, h] = v;
            let t1 = h
                .wrapping_add(e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25))
                .wrapping_add(g ^ e & (f ^ g))
                .wrapping_add(*k)
                .wrapping_add(word);
            let t2 = (a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22))
                .wrapping_add(a & b | c & (a | b));
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
            // Prepare in place the word needed 16 rounds later
            w[i % 16] = word
                .wrapping_add(w1.rotate_right(7) ^ w1.rotate_right(18) ^ w1 >> 3)
                .wrapping_add(w9)
                .wrapping_add(w14.rotate_right(17) ^ w14.rotate_right(19) ^ w14 >> 10);
        }
        for (state, v) in self.state.iter_mut().zip(v) {
            *state = state.wrapping_add(v);
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bits = u64::from(self.len) * 8;
        self.push(0x80);
        while self.len % 64 != 56 {
            self.push(0);
        }
        sha256::Sha256::update(&mut self, &bits.to_be_bytes());
        let mut hash = [0; 32];
        for (bytes, word) in hash.as_chunks_mut().0.iter_mut().zip(self.state) {
            *bytes = word.to_be_bytes();
        }
        hash
    }
}

impl sha256::Sha256 for Sha256 {
    fn new() -> Self {
        Self {
            state: INITIAL,
            block: [0; 16],
            len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        for byte in data {
            self.push(*byte);
        }
    }

    fn finalize(self, output: &mut [u8; 32]) {
        *output = self.finish();
    }
}

fn keyed(key: &[u8; 32], pad: u8, message: &[&[u8]]) -> [u8; 32] {
    let mut hasher: Sha256 = sha256::Sha256::new();
    for i in 0..64 {
        hasher.push(pad ^ key.get(i).unwrap_or(&0));
    }
    for part in message {
        sha256::Sha256::update(&mut hasher, part);
    }
    hasher.finish()
}

/// The parts of `message` are joined and treated as one message.
pub fn hmac(key: &[u8; 32], message: &[&[u8]]) -> [u8; 32] {
    keyed(key, 0x5c, &[&keyed(key, 0x36, message)])
}

/// For `verify`, OpenSK's default implementation compares in constant time.
pub struct Hmac;

impl Hmac256 for Hmac {
    fn mac(key: &[u8; 32], data: &[u8], output: &mut [u8; 32]) {
        *output = hmac(key, &[data]);
    }
}

pub struct Hkdf;

impl Hkdf256 for Hkdf {
    fn hkdf_256(ikm: &[u8], salt: &[u8; 32], info: &[u8], okm: &mut [u8; 32]) {
        *okm = hmac(&hmac(salt, &[ikm]), &[info, &[1]]);
    }
}
