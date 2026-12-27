// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Reads and writes CBOR without building a tree of values in between.
//!
//! Input is checked once as a whole, see [`check`]. After that, a [`FromCbor`] type looks up its
//! fields in the encoded map. Reading never stops early: the first error is kept in `status`, the
//! values read after it are meaningless and get discarded. This avoids the code to clean up
//! partially read types at every field.

use super::MAX_CBOR_NESTING_DEPTH;
use super::status_code::{Ctap2StatusCode, CtapResult};
use alloc::str;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

const UNSIGNED: u8 = 0;
const NEGATIVE: u8 = 1;
const BYTE_STRING: u8 = 2;
const TEXT_STRING: u8 = 3;
pub const ARRAY: u8 = 4;
pub const MAP: u8 = 5;
const TAG: u8 = 6;
const SIMPLE: u8 = 7;
const FALSE: u8 = 20;

/// All encoded map keys, so that a [`Key`] fits in a byte.
const KEYS: &[u8] =
    b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\
    \x14\x15\x16\x17\x20\x21\x22\
    \x62id\x64icon\x64name\x6BdisplayName\x63alg\x64type\x6Atransports\x68credBlob\
    \x6BcredProtect\x6Bhmac-secret\x6ClargeBlobKey\x6CminPinLength\x62rk\x62up\x62uv\
    \x63sig\x63x5c\x6AecdaaKeyId";

/// The key of a map entry, as an index into [`KEYS`]. Created with the `key!` macro.
#[derive(Clone, Copy)]
pub struct Key(u8);

/// Looks up a `Key` at compile time, from an integer or a string.
macro_rules! key {
    ($key:expr) => {
        const { $crate::ctap::cbor_map::KeyName($key).key() }
    };
}
pub(crate) use key;

pub struct KeyName<T>(pub T);

impl KeyName<i32> {
    pub const fn key(self) -> Key {
        let encoded = if self.0 >= 0 { self.0 } else { 0x1F - self.0 };
        let mut i = 0;
        while KEYS[i] as i32 != encoded {
            i += 1;
        }
        Key(i as u8)
    }
}

impl KeyName<&str> {
    pub const fn key(self) -> Key {
        let name = self.0.as_bytes();
        let mut i = 0;
        loop {
            let length = encoded_key_length(KEYS[i]);
            let mut matching = 0;
            while matching < name.len()
                && matching + 1 < length
                && KEYS[i + 1 + matching] == name[matching]
            {
                matching += 1;
            }
            if matching == name.len() && matching + 1 == length {
                assert!(i < 256);
                return Key(i as u8);
            }
            i += length;
        }
    }
}

const fn encoded_key_length(head: u8) -> usize {
    if head < TEXT_STRING << 5 {
        1
    } else {
        1 + (head & 0x1F) as usize
    }
}

impl Key {
    fn encoded(self) -> &'static [u8] {
        let key = &KEYS[self.0 as usize..];
        &key[..encoded_key_length(key[0])]
    }
}

/// Splits off the major type and the argument of the next item.
fn read_head(data: &mut &[u8]) -> Option<(u8, u64)> {
    let (first, rest) = data.split_first()?;
    let (major_type, info) = (first >> 5, first & 0x1F);
    let length = match info {
        0..=23 => {
            *data = rest;
            return Some((major_type, info as u64));
        }
        24..=27 => 1 << (info - 24),
        _ => return None,
    };
    let (argument, rest) = rest.split_at_checked(length)?;
    let value = argument.iter().fold(0, |v, b| v << 8 | *b as u64);
    let is_minimal = match length {
        1 => value >= 24,
        _ => value >> (4 * length) != 0,
    };
    *data = rest;
    is_minimal.then_some((major_type, value))
}

/// Splits off the next item. Returns None unless it is well-formed, supported and canonical.
fn skip_item(data: &mut &[u8], depth: u8) -> Option<()> {
    let (major_type, value) = read_head(data)?;
    match major_type {
        UNSIGNED => (),
        NEGATIVE => {
            i64::try_from(value).ok()?;
        }
        BYTE_STRING | TEXT_STRING => {
            let content = data.split_off(..usize::try_from(value).ok()?)?;
            if major_type == TEXT_STRING {
                str::from_utf8(content).ok()?;
            }
        }
        ARRAY | MAP | TAG => {
            let mut last_key: &[u8] = &[];
            for _ in 0..if major_type == TAG { 1 } else { value } {
                let depth = depth.checked_sub(1)?;
                if major_type == MAP {
                    let start = *data;
                    skip_item(data, depth)?;
                    // Comparing encoded items is the canonical order.
                    let key = &start[..start.len() - data.len()];
                    if key <= last_key {
                        return None;
                    }
                    last_key = key;
                }
                skip_item(data, depth)?;
            }
        }
        // Only false, true, null and undefined.
        _ => {
            if !(FALSE as u64..24).contains(&value) {
                return None;
            }
        }
    }
    Some(())
}

/// Records an error, unless there was one before.
#[inline(never)]
pub fn fail(status: &mut CtapResult<()>, error: Ctap2StatusCode) {
    if status.is_ok() {
        *status = Err(error);
    }
}

/// Returns the input if it is a single canonical item with at most four levels of nesting.
///
/// All input that `FromCbor::read` gets must have passed this check.
pub fn check<'a>(data: &'a [u8], status: &mut CtapResult<()>) -> &'a [u8] {
    let mut rest = data;
    if skip_item(&mut rest, MAX_CBOR_NESTING_DEPTH as u8).is_none() || !rest.is_empty() {
        fail(status, Ctap2StatusCode::CTAP2_ERR_INVALID_CBOR);
        return &[];
    }
    data
}

/// Checks and reads encoded CBOR.
pub fn parse<T: FromCbor>(data: &[u8]) -> CtapResult<T> {
    let mut status = Ok(());
    let value = T::read(check(data, &mut status), &mut status);
    status.map(|()| value)
}

/// Encodes a value. Returns an empty vector for None.
pub fn encode(value: &impl ToCbor) -> Vec<u8> {
    let mut data = Vec::new();
    value.write(&mut data);
    data
}

/// A type that can be read from CBOR.
pub trait FromCbor: Sized {
    /// Reads the item at the start of the data, which must have passed [`check`].
    ///
    /// Also gets empty data, if status already has an error.
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self;
}

/// Returns the argument and the content of the item, if it has the expected major type.
fn read_type<'a>(
    mut data: &'a [u8],
    expected_type: u8,
    status: &mut CtapResult<()>,
) -> (u64, &'a [u8]) {
    match read_head(&mut data) {
        Some((major_type, value)) if major_type == expected_type => (value, data),
        _ => {
            fail(status, Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            (0, &[])
        }
    }
}

fn read_string<'a>(data: &'a [u8], expected_type: u8, status: &mut CtapResult<()>) -> &'a [u8] {
    let (length, content) = read_type(data, expected_type, status);
    &content[..length as usize]
}

pub fn read_str<'a>(data: &'a [u8], status: &mut CtapResult<()>) -> &'a str {
    str::from_utf8(read_string(data, TEXT_STRING, status)).unwrap_or_default()
}

/// Calls the function with each element of the array, until there is an error.
pub fn read_array(
    data: &[u8],
    status: &mut CtapResult<()>,
    f: &mut dyn FnMut(&[u8], &mut CtapResult<()>),
) {
    let (length, mut data) = read_type(data, ARRAY, status);
    for _ in 0..length {
        f(data, status);
        if status.is_err() {
            break;
        }
        skip_item(&mut data, MAX_CBOR_NESTING_DEPTH as u8);
    }
}

impl FromCbor for u64 {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        read_type(data, UNSIGNED, status).0
    }
}

impl FromCbor for usize {
    /// Values that are too large would be silently truncated by a cast on platforms
    /// with a smaller pointer width, so they are rejected instead.
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        usize::try_from(u64::read(data, status)).unwrap_or_else(|_| {
            fail(status, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
            0
        })
    }
}

impl FromCbor for i64 {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let is_negative = data.first().is_some_and(|head| head >> 5 == NEGATIVE);
        let value = read_type(data, is_negative as u8, status).0;
        match i64::try_from(value) {
            Ok(value) if is_negative => -1 - value,
            Ok(value) => value,
            Err(_) => {
                fail(status, Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                0
            }
        }
    }
}

impl FromCbor for bool {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let value = data
            .first()
            .map_or(0, |head| head.wrapping_sub(SIMPLE << 5 | FALSE));
        if value > 1 {
            fail(status, Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        }
        value == 1
    }
}

impl FromCbor for Vec<u8> {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        read_string(data, BYTE_STRING, status).to_vec()
    }
}

impl FromCbor for String {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        read_str(data, status).to_string()
    }
}

impl<T: FromCbor> FromCbor for Vec<T> {
    fn read(data: &[u8], status: &mut CtapResult<()>) -> Self {
        let mut values = Vec::new();
        read_array(data, status, &mut |data, status| {
            values.push(T::read(data, status))
        });
        values
    }
}

/// Reads the fields of a map.
pub struct MapReader<'a> {
    length: u64,
    entries: &'a [u8],
    status: &'a mut CtapResult<()>,
}

impl<'a> MapReader<'a> {
    pub fn new(data: &'a [u8], status: &'a mut CtapResult<()>) -> Self {
        let (length, entries) = read_type(data, MAP, status);
        MapReader {
            length,
            entries,
            status,
        }
    }

    fn find(&self, key: Key) -> Option<&'a [u8]> {
        let mut data = self.entries;
        for _ in 0..self.length {
            let is_found = data.starts_with(key.encoded());
            skip_item(&mut data, MAX_CBOR_NESTING_DEPTH as u8);
            if is_found {
                return Some(data);
            }
            skip_item(&mut data, MAX_CBOR_NESTING_DEPTH as u8);
        }
        None
    }

    pub fn optional<T: FromCbor>(&mut self, key: Key) -> Option<T> {
        self.find(key).map(|data| T::read(data, self.status))
    }

    pub fn required<T: FromCbor>(&mut self, key: Key) -> T {
        self.required_or(key, Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER)
    }

    pub fn required_or<T: FromCbor>(&mut self, key: Key, error: Ctap2StatusCode) -> T {
        T::read(self.find_or(key, error), self.status)
    }

    fn find_or(&mut self, key: Key, error: Ctap2StatusCode) -> &'a [u8] {
        self.find(key).unwrap_or_else(|| {
            fail(self.status, error);
            &[]
        })
    }

    /// Records an error, unless there was one before.
    pub fn fail(&mut self, error: Ctap2StatusCode) {
        fail(self.status, error);
    }
}

/// An encoded CBOR item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawCbor(pub Vec<u8>);

impl FromCbor for RawCbor {
    fn read(data: &[u8], _status: &mut CtapResult<()>) -> Self {
        let mut rest = data;
        skip_item(&mut rest, MAX_CBOR_NESTING_DEPTH as u8);
        RawCbor(data[..data.len() - rest.len()].to_vec())
    }
}

impl ToCbor for RawCbor {
    fn write(&self, data: &mut Vec<u8>) {
        data.extend_from_slice(&self.0);
    }
}

/// A type that can be written as CBOR.
pub trait ToCbor {
    /// Appends the encoded item, or nothing if there is no value.
    fn write(&self, data: &mut Vec<u8>);
}

pub fn write_head(data: &mut Vec<u8>, major_type: u8, value: u64) {
    let (info, length) = match value {
        0..=23 => (value as u8, 0),
        24..=0xFF => (24, 1),
        0x100..=0xFFFF => (25, 2),
        0x10000..=0xFFFF_FFFF => (26, 4),
        _ => (27, 8),
    };
    data.push(major_type << 5 | info);
    data.extend_from_slice(&value.to_be_bytes()[8 - length..]);
}

impl<T: ToCbor> ToCbor for Option<T> {
    fn write(&self, data: &mut Vec<u8>) {
        if let Some(value) = self {
            value.write(data);
        }
    }
}

impl ToCbor for u64 {
    fn write(&self, data: &mut Vec<u8>) {
        write_head(data, UNSIGNED, *self);
    }
}

impl ToCbor for i64 {
    fn write(&self, data: &mut Vec<u8>) {
        let value = if *self < 0 { !*self } else { *self };
        write_head(data, (*self < 0) as u8, value as u64);
    }
}

impl ToCbor for bool {
    fn write(&self, data: &mut Vec<u8>) {
        write_head(data, SIMPLE, (FALSE + *self as u8) as u64);
    }
}

impl ToCbor for [u8] {
    fn write(&self, data: &mut Vec<u8>) {
        write_head(data, BYTE_STRING, self.len() as u64);
        data.extend_from_slice(self);
    }
}

impl ToCbor for Vec<u8> {
    fn write(&self, data: &mut Vec<u8>) {
        self[..].write(data);
    }
}

impl ToCbor for str {
    fn write(&self, data: &mut Vec<u8>) {
        write_head(data, TEXT_STRING, self.len() as u64);
        data.extend_from_slice(self.as_bytes());
    }
}

impl ToCbor for &str {
    fn write(&self, data: &mut Vec<u8>) {
        (**self).write(data);
    }
}

impl ToCbor for &[u8] {
    fn write(&self, data: &mut Vec<u8>) {
        (**self).write(data);
    }
}

impl ToCbor for String {
    fn write(&self, data: &mut Vec<u8>) {
        self[..].write(data);
    }
}

impl<T: ToCbor> ToCbor for Vec<T> {
    fn write(&self, data: &mut Vec<u8>) {
        write_head(data, ARRAY, self.len() as u64);
        for value in self {
            value.write(data);
        }
    }
}

/// Writes a map with less than 24 entries.
pub struct MapWriter<'a> {
    data: &'a mut Vec<u8>,
    start: usize,
}

impl<'a> MapWriter<'a> {
    pub fn new(data: &'a mut Vec<u8>) -> Self {
        let start = data.len();
        data.push(MAP << 5);
        MapWriter { data, start }
    }

    /// Appends an entry, unless the value is None. Keys must be in canonical order.
    ///
    /// Size: The value is a trait object, so that this function is only compiled once.
    #[inline(never)]
    pub fn put(&mut self, key: Key, value: &dyn ToCbor) {
        let key_start = self.data.len();
        self.data.extend_from_slice(key.encoded());
        let value_start = self.data.len();
        value.write(self.data);
        if self.data.len() == value_start {
            self.data.truncate(key_start);
        } else {
            self.data[self.start] += 1;
        }
    }
}

/// Converts from and into `cbor::Value`, to compare with an independent implementation.
#[cfg(test)]
macro_rules! convert_with_values {
    (read: $($read:ty),*; write: $($write:ty),*;) => {
        $(
            impl TryFrom<sk_cbor::Value> for $read {
                type Error = Ctap2StatusCode;

                fn try_from(value: sk_cbor::Value) -> CtapResult<Self> {
                    let mut data = Vec::new();
                    sk_cbor::write(value, &mut data).unwrap();
                    $crate::ctap::cbor_map::parse(&data)
                }
            }
        )*
        $(
            impl From<$write> for sk_cbor::Value {
                fn from(value: $write) -> sk_cbor::Value {
                    $crate::ctap::cbor_read(&$crate::ctap::cbor_map::encode(&value)).unwrap()
                }
            }
        )*
    };
}
#[cfg(test)]
pub(crate) use convert_with_values;

#[cfg(test)]
convert_with_values! {
    read: RawCbor;
    write: RawCbor;
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::ctap::{cbor_read, cbor_write};
    use alloc::vec;
    use sk_cbor::{cbor_array, cbor_bool, cbor_int, cbor_map, cbor_null, cbor_tagged};

    /// Compares the check to the reader that builds a tree of values.
    fn assert_same_check(data: &[u8]) -> bool {
        let is_valid = parse::<RawCbor>(data).is_ok();
        assert_eq!(is_valid, cbor_read(data).is_ok(), "{data:02X?}");
        is_valid
    }

    #[test]
    fn test_check_short_input() {
        assert!(!assert_same_check(&[]));
        for i in 0..=0xFFFF_u32 {
            assert_same_check(&i.to_le_bytes()[..1]);
            assert_same_check(&i.to_le_bytes()[..2]);
        }
        // At least one byte per major type, length encoding and UTF-8 class.
        let bytes = [
            0x00, 0x01, 0x17, 0x18, 0x19, 0x1C, 0x20, 0x38, 0x3B, 0x40, 0x41, 0x58, 0x60, 0x61,
            0x62, 0x80, 0x81, 0x82, 0x9F, 0xA0, 0xA1, 0xA2, 0xC0, 0xC2, 0xD8, 0xF4, 0xF6, 0xF7,
            0xF8, 0xFF,
        ];
        for a in bytes {
            for b in bytes {
                for c in bytes {
                    assert_same_check(&[a, b, c]);
                    for d in bytes {
                        assert_same_check(&[a, b, c, d]);
                    }
                }
            }
        }
    }

    #[test]
    fn test_check_mutated_input() {
        let value = cbor_map! {
            0x01 => vec![0x42; 32],
            0x02 => cbor_map! { "id" => "example.com", "name" => "\u{3042}\u{1F511}" },
            0x03 => cbor_array![cbor_array![cbor_array![], 1], cbor_tagged!(0x1234, cbor_null!())],
            0x18 => cbor_int!(i64::MIN),
            0x100 => u64::MAX,
            -1 => cbor_bool!(true),
            "displayName" => vec![0x42; 300],
        };
        let mut data = Vec::new();
        cbor_write(value, &mut data).unwrap();
        assert!(assert_same_check(&data));
        for i in 0..data.len() {
            assert!(!assert_same_check(&data[..i]));
            for byte in 0..=0xFF {
                let mut mutated = data.clone();
                mutated[i] = byte;
                assert_same_check(&mutated);
                mutated.remove(i);
                assert_same_check(&mutated);
            }
        }
    }

    #[test]
    fn test_check_nesting() {
        for depth in 0..8 {
            for inner in [0x00, 0x80, 0xA0] {
                for outer in [&[0x81][..], &[0xA1, 0x00], &[0xC1]] {
                    let mut data = outer.repeat(depth);
                    data.push(inner);
                    assert_eq!(assert_same_check(&data), depth <= 4);
                }
            }
        }
    }

    #[test]
    fn test_integers() {
        for shift in 0..64 {
            for value in [(1_u64 << shift) - 1, 1 << shift, u64::MAX >> shift] {
                let mut expected = Vec::new();
                cbor_write(value.into(), &mut expected).unwrap();
                assert_eq!(encode(&value), expected);
                assert_eq!(parse(&expected), Ok(value));
                for value in [value as i64, !(value as i64)] {
                    let mut expected = Vec::new();
                    cbor_write(value.into(), &mut expected).unwrap();
                    assert_eq!(encode(&value), expected);
                    assert_eq!(parse(&expected), Ok(value));
                }
            }
        }
    }

    #[test]
    fn test_map() {
        let data = encode(&RawCbor(vec![
            0xA2, 0x01, 0x05, 0x62, b'i', b'd', 0x41, 0x07,
        ]));
        let mut status = Ok(());
        let mut map = MapReader::new(&data, &mut status);
        assert_eq!(map.required::<u64>(key!(0x01)), 5);
        assert_eq!(map.optional::<u64>(key!(0x02)), None);
        assert_eq!(map.required::<Vec<u8>>(key!("id")), vec![0x07]);
        assert_eq!(map.optional::<Vec<u8>>(key!("icon")), None);
        map.required::<u64>(key!(0x02));
        // Only the first error counts.
        map.required::<u64>(key!("id"));
        assert_eq!(status, Err(Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER));

        let mut written = Vec::new();
        let mut map = MapWriter::new(&mut written);
        map.put(key!(0x01), &5_u64);
        map.put(key!(0x02), &None::<u64>);
        map.put(key!("id"), &&[0x07][..]);
        assert_eq!(written, data);
    }
}
