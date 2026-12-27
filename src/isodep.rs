//! The ISO-DEP block layer for NFC (ISO 14443-4) and the CTAP APDUs (CTAP 2.3, section 11.3).
//! The firmware's iso14443_4a_listener only answers RATS and has no block layer.

use alloc::vec::Vec;
use core::mem;

use crate::{link, nfc};

const AID: [u8; 8] = [0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01];
/// Same as maxMsgSize in getInfo.
const MAX_COMMAND: usize = 2048;
/// An extended-length APDU has 7 bytes before the data and 2 after it.
const MAX_APDU: usize = MAX_COMMAND + 9;
/// The firmware's transmit function times out after 10 ms, which is about 115 bytes at 106 kbps (including the CRC).
const MAX_FRAME: usize = 112;
/// FSCI 8 (receives up to 256 bytes), 106 kbps only, FWI 8 (about 77 ms), no CID or NAD.
/// Android turned its field off about 0.8 s after a request even with FWI 14.
/// A higher value would only delay the retransmission of lost frames.
const ATS: [u8; 5] = [5, 0x78, 0x80, 0x80, 0x00];
/// The waiting time extension is 4 times 77 ms. Reply within it, with some margin.
const WTXM: u8 = 4;
const FIRST_WAIT_MS: u32 = 40;
const EXTENDED_WAIT_MS: u32 = 240;
/// The firmware adds 1 before waiting.
/// shortcut: a field loss under 10 ms while waiting can be missed, and selection is then not answered until the next loss.
/// Shorten this if it happens with real phones.
const POLL_MS: u32 = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Ignore,
    /// Send `tx`.
    Send,
    /// Send `tx`, then go to the halted state.
    Deselect,
    Halt,
}

struct Apdu<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    data: &'a [u8],
    le: usize,
}

impl<'a> Apdu<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&[cla, ins, p1, _p2], body) = bytes.split_first_chunk()?;
        let or_max = |le: usize, max| if le == 0 { max } else { le };
        let (data, le) = match *body {
            [] => (&[][..], 256),
            [le] => (&[][..], or_max(le.into(), 256)),
            [0, a, b] => (&[][..], or_max(u16::from_be_bytes([a, b]).into(), 65536)),
            [0, a, b, ref rest @ ..] => {
                let (data, le) = rest.split_at_checked(u16::from_be_bytes([a, b]).into())?;
                let le = match *le {
                    [] => 0,
                    [a, b] => u16::from_be_bytes([a, b]).into(),
                    _ => return None,
                };
                (data, or_max(le, 65536))
            }
            [lc, ref rest @ ..] => {
                let (data, le) = rest.split_at_checked(lc.into())?;
                let le = match *le {
                    [] => 0,
                    [le] => le.into(),
                    _ => return None,
                };
                (data, or_max(le, 256))
            }
        };
        Some(Self {
            cla,
            ins,
            p1,
            data,
            le,
        })
    }
}

pub struct Card {
    /// Whether RATS was received.
    active: bool,
    /// The longest frame the reader can receive (including the CRC).
    fsd: usize,
    block: u8,
    selected: bool,
    /// The reader polls with NFCCTAP_GETRESPONSE.
    polling: bool,
    /// Waiting for the main thread's response.
    waiting: bool,
    /// The numbers of the peer and the request.
    session: u32,
    id: u32,
    le: usize,
    /// The APDU being received, and a CTAP request that spans several APDUs.
    apdu: Vec<u8>,
    command: Vec<u8>,
    /// The response being sent, how much of it was sent, and the rest to hand out with GET RESPONSE.
    out: Vec<u8>,
    sent: usize,
    rest: Vec<u8>,
    /// The last frame sent (without the CRC). Also used for retransmission.
    pub tx: Vec<u8>,
}

impl Card {
    pub const fn new() -> Self {
        Self {
            active: false,
            fsd: 0,
            block: 1,
            selected: false,
            polling: false,
            waiting: false,
            session: 0,
            id: 0,
            le: 0,
            apdu: Vec::new(),
            command: Vec::new(),
            out: Vec::new(),
            sent: 0,
            rest: Vec::new(),
            tx: Vec::new(),
        }
    }

    /// The peer left or selected us again. Moves on to the next peer number,
    /// so that old responses and unfinished exchanges do not get mixed in.
    pub fn reset(&mut self) {
        self.drop_request();
        *self = Self {
            session: self.session.wrapping_add(1),
            id: self.id,
            ..Self::new()
        };
    }

    fn drop_request(&mut self) {
        if mem::take(&mut self.waiting) {
            link::cancel(self.id);
        }
    }

    /// Handles one frame whose CRC was checked and removed.
    pub fn receive(&mut self, rx: &[u8]) -> Action {
        let Some((&pcb, data)) = rx.split_first() else {
            return Action::Ignore;
        };
        if !self.active {
            return match (pcb, data) {
                (0xe0, &[param]) => {
                    const FSD: [u16; 9] = [16, 24, 32, 40, 48, 64, 96, 128, 256];
                    self.fsd = FSD[usize::from(param >> 4).min(8)].into();
                    self.active = true;
                    self.transmit(&ATS)
                }
                (0x50, &[0]) => Action::Halt,
                _ => Action::Ignore,
            };
        }
        match pcb {
            // After a failed read, the firmware may pass the previous frame again
            0x02 | 0x03 | 0x12 | 0x13 if pcb & 1 == self.block => Action::Send,
            0x02 | 0x03 | 0x12 | 0x13 => {
                self.block ^= 1;
                self.out.clear();
                self.sent = 0;
                if self.apdu.len() <= MAX_APDU {
                    self.apdu.extend_from_slice(data);
                }
                if pcb & 0x10 != 0 {
                    return self.transmit(&[0xa2 | self.block]);
                }
                let apdu = mem::take(&mut self.apdu);
                let sw = if apdu.len() > MAX_APDU {
                    0x6700
                } else {
                    match self.execute(&apdu) {
                        Ok(sw) => sw,
                        Err(action) => return action,
                    }
                };
                self.respond(Vec::new(), sw)
            }
            // An R-block with the same number asks for the last block again
            0xa2 | 0xa3 | 0xb2 | 0xb3 if pcb & 1 == self.block => Action::Send,
            0xb2 | 0xb3 => self.transmit(&[0xa2 | self.block]),
            0xa2 | 0xa3 if self.sent < self.out.len() => {
                self.block ^= 1;
                self.send_block()
            }
            0xf2 if self.waiting => self.wait(EXTENDED_WAIT_MS),
            0xc2 => {
                self.reset();
                self.transmit(&[0xc2]);
                Action::Deselect
            }
            // PPS. Only answers a confirmation to stay at 106 kbps
            0xd0 if matches!(data, [0x01] | [0x11, 0x00]) => self.transmit(&[0xd0]),
            _ => Action::Ignore,
        }
    }

    /// Returns the SW of a response without a body; for others, decides what to send first.
    fn execute(&mut self, bytes: &[u8]) -> Result<u16, Action> {
        let Some(apdu) = Apdu::parse(bytes) else {
            return Ok(0x6700);
        };
        self.le = apdu.le;
        if (apdu.cla, apdu.ins, apdu.p1) == (0x00, 0xa4, 0x04) {
            self.drop_request();
            self.command.clear();
            self.rest.clear();
            self.session = self.session.wrapping_add(1);
            self.selected = apdu.data == AID;
            return if self.selected {
                Err(self.respond(b"FIDO_2_0".to_vec(), 0x9000))
            } else {
                Ok(0x6a82)
            };
        }
        if !self.selected {
            return Ok(0x6985);
        }
        match (apdu.cla, apdu.ins) {
            (0x80 | 0x90, 0x10) => {
                self.drop_request();
                self.rest.clear();
                if self.command.len() + apdu.data.len() > MAX_COMMAND {
                    self.command.clear();
                    return Ok(0x6700);
                }
                self.command.extend_from_slice(apdu.data);
                if apdu.cla == 0x90 {
                    return Ok(0x9000);
                }
                self.id += 1;
                self.waiting = true;
                self.polling = apdu.p1 & 0x80 != 0;
                link::post(link::Message {
                    id: self.id,
                    session: self.session,
                    bytes: mem::take(&mut self.command),
                });
                Err(self.wait(FIRST_WAIT_MS))
            }
            (0x80, 0x11) if self.waiting => {
                if apdu.p1 == 0x11 {
                    link::cancel(self.id);
                }
                Err(self.wait(FIRST_WAIT_MS))
            }
            (0x80, 0x12) if apdu.p1 == 1 => {
                self.drop_request();
                self.session = self.session.wrapping_add(1);
                self.selected = false;
                Ok(0x9000)
            }
            (0x00 | 0x80, 0xc0) if !self.rest.is_empty() => {
                let rest = mem::take(&mut self.rest);
                Err(self.reply(rest))
            }
            (0x00 | 0x80, 0xc0 | 0x11) => Ok(0x6985),
            _ => Ok(0x6d00),
        }
    }

    /// Waits for the main thread's response. If it is late, returns a waiting time extension or "processing".
    fn wait(&mut self, ms: u32) -> Action {
        let tick = || unsafe { flipperzero_sys::furi_get_tick() };
        let start = tick();
        loop {
            if let Some(reply) = link::reply(self.id) {
                self.waiting = false;
                return self.reply(reply);
            }
            if nfc::field_lost() {
                self.reset();
                return Action::Halt;
            }
            if tick().wrapping_sub(start) >= ms {
                break;
            }
            unsafe { flipperzero_sys::furi_delay_ms(POLL_MS) };
        }
        if self.polling {
            self.respond([link::status(self.id)].to_vec(), 0x9100)
        } else {
            self.transmit(&[0xf2, WTXM])
        }
    }

    fn reply(&mut self, mut body: Vec<u8>) -> Action {
        self.rest = body.split_off(self.le.min(body.len()));
        let sw = match self.rest.len() {
            0 => 0x9000,
            left @ 1..=255 => 0x6100 | left as u16,
            _ => 0x6100,
        };
        self.respond(body, sw)
    }

    fn respond(&mut self, body: Vec<u8>, sw: u16) -> Action {
        self.out = body;
        self.out.extend_from_slice(&sw.to_be_bytes());
        self.sent = 0;
        self.send_block()
    }

    fn send_block(&mut self) -> Action {
        // Subtract 1 byte for the PCB and 2 for the CRC
        let room = self.fsd.min(MAX_FRAME) - 3;
        let left = &self.out[self.sent..];
        let more = left.len() > room;
        let part = &left[..left.len().min(room)];
        self.tx.clear();
        self.tx.push(0x02 | u8::from(more) << 4 | self.block);
        self.tx.extend_from_slice(part);
        self.sent += part.len();
        Action::Send
    }

    fn transmit(&mut self, frame: &[u8]) -> Action {
        self.tx.clear();
        self.tx.extend_from_slice(frame);
        Action::Send
    }
}
