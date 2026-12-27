# /// script
# requires-python = ">=3.11"
# dependencies = ["unicorn==2.1.4", "pyelftools==0.32", "fido2==2.0.0", "cryptography"]
# ///
"""Runs the built .fap itself on a Cortex-M4 emulator and uses it from a real FIDO client.

    uv run tests/emulate.py            # all tests
    uv run tests/emulate.py --cycles   # also counts instructions for registration and sign-in (slow)

Firmware functions are played by the Python stand-ins below. The real USB, screen and unique key cannot be checked here.
"""

import hashlib
import hmac
import os
import struct
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from elftools.elf.elffile import ELFFile
from fido2 import cbor
from fido2.cose import ES256
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.blob import LargeBlobs
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin, PinProtocolV1, PinProtocolV2
from fido2.hid import CAPABILITY, CTAPHID, CtapHidDevice
from fido2.hid.base import CtapHidConnection, HidDescriptor
from unicorn import UC_ARCH_ARM, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc, UcError
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
    UC_CPU_ARM_CORTEX_M4,
)

FAP = Path(__file__).parent.parent / "target/thumbv7em-none-eabihf/release/iruka.fap"
KAT = FAP.parent / "examples/kat"
# On a real device the loader relays calls to distant functions. Here the stand-ins are placed within reach
CODE, HEAP, STACK, STUBS = 0x20000000, 0x30000000, 0x38000000, 0x20800000
HEAP_SIZE = 0x8000  # the free memory on a real device is unknown here. Requests that need more than 32 KB fail
SCRATCH = STACK + 0xF000
SCRATCH_LOW = STACK + 0xC000
FIRMWARE = 0x39000000  # memory owned by the firmware (not counted in the app's heap)
ARGUMENT = 0x3A000000
USB_PAGE, ENDPOINT, NAK, VALID = 0x40006000, 0x40006804, 0x20, 0x30
RETURN = STUBS + 0xFFF0
DATA_SYMBOL = STUBS + 0x8000
PAINT = b"\xa5"
FSE_OK, FSE_NOT_READY, FSE_NOT_EXIST = 0, 1, 3
FLAG_TIMEOUT, FLAG_NO_CLEAR, FOREVER = 0xFFFFFFFE, 2, 0xFFFFFFFF
USB_DISCONNECTED, USB_CONNECTED, USB_REQUEST = 0, 1, 2
KEY_UP, KEY_DOWN, KEY_RIGHT, KEY_LEFT, KEY_OK, KEY_BACK = range(6)
TYPE_PRESS, TYPE_SHORT, TYPE_LONG = 0, 2, 3
SHORT, HOLD = (TYPE_PRESS, TYPE_SHORT), (TYPE_PRESS, TYPE_LONG)
IDLE = "Ready: USB / NFC", "Ready: USB", "Connect USB or tap NFC", "Connect USB"
CTAPHID_CANCEL = 0x91
NFC_USER_ABORT, NFC_FIELD_OFF, NFC_RX_END, NFC_ACTIVATED = 0, 2, 6, 7
NFC_CONTINUE, NFC_SLEEP = 0, 3
DIRECTORY = "/ext/apps_data/iruka"


class PowerLoss(Exception):
    pass


class Crash(Exception):
    pass


class Aes1:
    """AES1 of the STM32WB: the registers used by crypto_key_init and crypto_process_block in furi_hal_crypto.c.

    Arguments and results are register values (key is KEYR7..0, iv is IVR3..0, words are in DINR / DOUTR order).
    With DATATYPE=0 (no swapping), the highest byte of the first word is the first byte for AES.
    check_aes_model compares this order with the firmware's own test values.
    """

    def __init__(self, key, iv, mode=modes.CBC):
        self.cipher = Cipher(algorithms.AES(struct.pack(">8I", *key)), mode(struct.pack(">4I", *iv)))
        self.engine = None  # (direction, state of the computation). IVR keeps the chaining value until unload

    def process(self, words, decrypt=False):
        if not self.engine:
            self.engine = decrypt, self.cipher.decryptor() if decrypt else self.cipher.encryptor()
        assert self.engine[0] == decrypt, "encryption and decryption mixed within one load"
        return struct.unpack(">4I", self.engine[1].update(struct.pack(">4I", *words)))


def crc_a(data):
    crc = 0x6363
    for byte in data:
        byte ^= crc & 0xFF
        byte = (byte ^ byte << 4) & 0xFF
        crc = crc >> 8 ^ byte << 8 ^ byte << 3 ^ byte >> 4
    return struct.pack("<H", crc & 0xFFFF)


class Flipper:
    """One run of the app. files and device_key carry over between runs."""

    max_stack = max_heap = max_nfc_stack = max_draw_stack = 0

    def __init__(
        self,
        files,
        device_key=b"D" * 32,
        usb_locked=False,
        power_loss_after=None,
        fail_at=(),
        count_cycles=False,
        fap=None,
        argument=b"",
        random=os.urandom,
    ):
        self.files, self.device_key, self.usb_locked, self.fap = files, device_key, usb_locked, fap or FAP
        self.random = random
        self.aes = None  # an Aes1 only while a key is loaded. The firmware holds the mutex during that time
        self.aes_fails_after = None  # how many more blocks until AES1 stops responding
        self.power_loss_after = power_loss_after  # cut the power after this many changes to the SD card
        self.fail_at = fail_at  # which SD operations to fail (one or more)
        self.storage_calls = self.storage_error = 0
        self.write_calls = []
        self.directories = {path.rsplit("/", 1)[0] for path in files}
        self.host_reads = self.semaphore = True
        self.connected = self.notified = self.dirty = False
        self.last_packet = self.silence = 0
        self.flags = self.instructions = 0
        self.now = 1_000_000
        self.resume_at = None  # when the PC starts reading again
        self.inbox, self.outbox, self.handles, self.screen = [], [], {}, []
        self.button = KEY_OK  # the button pressed on approval screens. None does nothing, and a function is called
        self.asked = []
        self.vibrations = 0
        self.alerted, self.guard = 0, 500  # when the approval screen appeared, and how long a person takes to press
        self.keyboard = None  # the open keyboard. If front, it is above the app's screen
        self.while_working = None  # a function called once while a request is processed (when storage is read)
        self.usb = "original"
        self.free_blocks, self.blocks = [(HEAP, HEAP_SIZE)], {}
        self.live = self.peak = 0
        self.callbacks = {}
        self.exit_code = self.stop = self.later = None
        self.nfc = self.nfc_tx = None  # (function, argument) while NFC is open, and the last frame sent
        self.in_nfc_thread = False
        self.field = True  # the reader's field
        self.leaves_while_waiting = False
        self.buffers, self.firmware_top = {}, FIRMWARE

        self.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
        uc.mem_map(CODE, 0x40000)
        uc.mem_map(HEAP, HEAP_SIZE)
        uc.mem_map(STACK, 0x10000)
        uc.mem_map(STUBS, 0x10000)
        uc.mem_map(FIRMWARE, 0x1000)
        uc.mem_map(USB_PAGE, 0x1000)
        # Do not stop if floating-point instructions are used (CPACR)
        uc.mem_map(0xE000E000, 0x1000)
        self.load()
        uc.hook_add(UC_HOOK_CODE, self.on_stub, begin=STUBS, end=STUBS + 0xFFFF)
        if count_cycles:
            uc.hook_add(UC_HOOK_BLOCK, self.on_block, begin=CODE, end=CODE + 0x3FFFF)
        self.stack_top = STACK + self.stack_size
        uc.mem_write(STACK, PAINT * self.stack_size)
        if argument:
            uc.mem_map(ARGUMENT, (len(argument) + 0xFFF) & ~0xFFF)
            uc.mem_write(ARGUMENT, argument)
        self.context = self.start(self.entry, ARGUMENT if argument else 0)
        self.run()

    # --- Loading and running ---

    def load(self):
        with self.fap.open("rb") as f:
            elf = ELFFile(f)
            base, address = {}, CODE
            for index, section in enumerate(elf.iter_sections()):
                if section["sh_flags"] & 2:
                    address = (address + 7) & ~7
                    base[index] = address
                    if section["sh_type"] != "SHT_NOBITS":
                        self.uc.mem_write(address, section.data())
                    address += section["sh_size"]
            self.loaded = sum(elf.get_section(i)["sh_size"] for i in base)
            # Manifest: magic, version, api, target, stack_size
            meta = elf.get_section_by_name(".fapmeta").data()
            self.stack_size = struct.unpack_from("<H", meta, 14)[0]

            symbols = elf.get_section_by_name(".symtab")
            self.stubs = {}
            resolved = {}
            for index, symbol in enumerate(symbols.iter_symbols()):
                where = symbol["st_shndx"]
                if where in base:
                    resolved[index] = base[where] + symbol["st_value"]
                elif where == "SHN_UNDEF" and symbol.name == "usb_hid_u2f":
                    resolved[index] = DATA_SYMBOL
                elif where == "SHN_UNDEF" and symbol.name:
                    if not hasattr(self, symbol.name.lstrip("_")):
                        raise SystemExit(f"no stand-in for: {symbol.name}")
                    stub = STUBS + 4 * len(self.stubs)
                    self.stubs[stub] = getattr(self, symbol.name.lstrip("_"))
                    resolved[index] = stub | 1
            for section in elf.iter_sections():
                if section["sh_type"] == "SHT_REL" and section["sh_info"] in base:
                    for rel in section.iter_relocations():
                        at = base[section["sh_info"]] + rel["r_offset"]
                        self.relocate(at, rel["r_info_type"], resolved[rel["r_info_sym"]])
            # Counted the same way as the loader (elf_file_load_sections in elf_file.c)
            self.entry = base[elf.get_section_index(".text")] + elf["e_entry"]

    def relocate(self, at, kind, target):
        if kind == 2:  # R_ARM_ABS32
            self.uc.mem_write(at, struct.pack("<I", (self.u32(at) + target) & 0xFFFFFFFF))
        elif kind in (10, 30):  # R_ARM_THM_CALL, R_ARM_THM_JUMP24
            hi, lo = struct.unpack("<HH", self.uc.mem_read(at, 4))
            s, j1, j2 = hi >> 10 & 1, lo >> 13 & 1, lo >> 11 & 1
            offset = s << 24 | (1 ^ j1 ^ s) << 23 | (1 ^ j2 ^ s) << 22 | (hi & 0x3FF) << 12 | (lo & 0x7FF) << 1
            offset = (offset - (s << 25)) + (target & ~1) - at
            assert -(1 << 24) <= offset < 1 << 24
            s = offset >> 24 & 1
            j1, j2 = 1 ^ (offset >> 23 & 1) ^ s, 1 ^ (offset >> 22 & 1) ^ s
            hi = hi & 0xF800 | s << 10 | offset >> 12 & 0x3FF
            lo = lo & 0xD000 | j1 << 13 | j2 << 11 | offset >> 1 & 0x7FF
            self.uc.mem_write(at, struct.pack("<HH", hi, lo))
        else:
            raise SystemExit(f"unsupported relocation: {kind}")

    def start(self, function, *args):
        for register, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            self.uc.reg_write(register, value)
        self.uc.reg_write(UC_ARM_REG_SP, self.stack_top)
        self.uc.reg_write(UC_ARM_REG_LR, RETURN | 1)
        self.uc.reg_write(UC_ARM_REG_PC, function | 1)
        return self.uc.context_save()

    def emulate(self):
        while True:
            self.stop = None
            try:
                self.uc.emu_start(self.uc.reg_read(UC_ARM_REG_PC) | 1, 0xFFFFFFFE)
            except UcError as error:
                if self.stop is None:
                    raise Crash(f"{error} pc={self.uc.reg_read(UC_ARM_REG_PC):#x}") from error
            if isinstance(self.stop, Exception):
                raise self.stop
            if not self.later:
                return
            # A stand-in is waiting for a function on another thread to finish
            action, self.later = self.later, None
            action()
            self.uc.reg_write(UC_ARM_REG_PC, self.uc.reg_read(UC_ARM_REG_LR))

    def call(self, name, *args):
        """Runs a function called from the GUI thread or an interrupt, on another stack."""
        function, context = self.callbacks[name]
        self.invoke(function, *(context if a is None else a for a in args))

    def invoke(self, function, *args):
        saved, main_stack, self.stack_top = self.uc.context_save(), self.stack_top, SCRATCH - 16
        self.start(function & ~1, *args)
        self.emulate()
        assert self.stop == "return"
        result = self.uc.reg_read(UC_ARM_REG_R0)
        self.stack_top = main_stack
        self.uc.context_restore(saved)
        return result

    def run(self):
        """Runs until the app waits indefinitely for the next input."""
        self.uc.context_restore(self.context)
        resumed = True
        while True:
            self.emulate()
            Flipper.max_stack = max(Flipper.max_stack, self.stack_used())
            Flipper.max_heap = max(Flipper.max_heap, self.peak)
            if self.stop == "working":
                action, self.while_working = self.while_working, None
                action(self)
                continue
            assert not self.aes, "waiting with an AES1 key still loaded"
            if self.stop == "return":
                self.exit_code = self.uc.reg_read(UC_ARM_REG_R0)
                return
            mask, options, timeout = (self.uc.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
            if self.inbox and not self.notified:
                # As with real interrupts, no further notification comes until it is read
                self.notified = True
                self.call("usb", USB_REQUEST, None)
            # A timed wait without an approval screen is either for the rest of a USB request or a result screen.
            # If nothing has happened by the next call, let it time out
            partial = timeout != FOREVER and not self.asking()
            if not self.flags & mask and timeout != FOREVER and not partial:
                self.approve(timeout)
            ready = self.flags & mask
            if not ready and (timeout == FOREVER or partial and not resumed):
                self.context = self.uc.context_save()
                return
            if not ready and partial:
                self.now += timeout
            resumed = False
            self.uc.reg_write(UC_ARM_REG_R0, self.flags if ready else FLAG_TIMEOUT)
            if not options & FLAG_NO_CLEAR:
                self.flags &= ~ready
            self.uc.reg_write(UC_ARM_REG_PC, self.uc.reg_read(UC_ARM_REG_LR))

    def asking(self):
        """The title and the peer of the approval screen, if one is shown."""
        texts = self.redraw()
        return next((f"{texts[0]} {text}" for text in texts if text in ("via USB", "via NFC")), None)

    def approve(self, timeout):
        """Waiting for approval: a person presses a button, or time passes with nothing done."""
        # An OK right after it appears is not accepted
        if self.button is None or self.now - self.alerted < self.guard:
            self.now += timeout
            return
        self.asked.append(self.asking())
        if callable(self.button):
            self.button(self)
        else:
            erase = self.asked[-1].startswith("Erase") and self.button == KEY_OK
            self.press(self.button, HOLD if erase else SHORT)
        self.now += 1

    def tap(self, *keys, kinds=SHORT):
        """Presses buttons while there is no request, and returns the text on the screen."""
        for key in keys:
            self.press(key, kinds)
            self.run()
        return self.redraw()

    def type(self, text):
        """Types on the keyboard and saves."""
        assert self.keyboard and self.keyboard["front"], self.redraw()
        assert len(text) < self.keyboard["size"]
        self.uc.mem_write(self.keyboard["buffer"], text.encode() + b"\0")
        self.callbacks["save"] = self.keyboard["save"]
        self.call("save", None)
        self.run()
        return self.redraw()

    def is_ready(self):
        """Letting a result screen time out returns to the home screen."""
        for _ in range(2):  # the first may end on a leftover wake-up signal
            self.run()
        return self.redraw()[0] in IDLE

    def press(self, key, kinds=SHORT, remote=False):
        if self.keyboard and self.keyboard["front"]:
            assert key == KEY_BACK, "use type to operate the keyboard"
            self.callbacks["leave"] = self.keyboard["leave"]
            self.call("leave", None)
            return
        for kind in kinds:
            self.uc.mem_write(SCRATCH, struct.pack("<IBB", remote, key, kind))
            self.call("input", SCRATCH, None)

    def redraw(self):
        if self.dirty:
            self.dirty, self.screen, self.drawn = False, [], []
            self.uc.mem_write(SCRATCH_LOW, PAINT * (SCRATCH - SCRATCH_LOW))
            self.call("draw", 0, None)
            painted = bytes(self.uc.mem_read(SCRATCH_LOW, SCRATCH - SCRATCH_LOW))
            Flipper.max_draw_stack = max(Flipper.max_draw_stack, len(painted.lstrip(PAINT)))
        if self.keyboard and self.keyboard["front"]:
            return [self.text(self.keyboard["header"]), self.text(self.keyboard["buffer"])]
        return self.screen

    def plug(self, connected):
        """Plugs the cable in or out, in the same order as suspend / wakeup in furi_hal_usb_u2f.c."""
        if connected:
            self.endpoint(NAK)
        elif self.connected:
            self.semaphore = True
        self.connected = connected
        self.call("usb", USB_CONNECTED if connected else USB_DISCONNECTED, None)

    def endpoint(self, state):
        self.uc.mem_write(ENDPOINT, struct.pack("<H", state))

    def drain(self):
        """The PC starts reading again."""
        self.host_reads = self.semaphore = True
        self.endpoint(NAK)

    def quit(self):
        for _ in range(9):
            self.tap(KEY_BACK)
            if self.exit_code is not None:
                return self.exit_code
        raise AssertionError(f"does not finish: {self.redraw()}")

    def on_block(self, uc, address, size, _):
        self.instructions += size / 2.6  # average length of a Thumb-2 instruction

    def on_stub(self, uc, address, size, _):
        if address == RETURN:
            self.stop = "return"
            return uc.emu_stop()
        args = [uc.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        try:
            result = self.stubs[address](*args)
        except Exception as error:
            self.stop = error
            return uc.emu_stop()
        if self.stop == "wait":
            return uc.emu_stop()
        back = uc.reg_read(UC_ARM_REG_LR)
        # Real functions clobber caller-saved registers. Functions without a return value clobber r0 too
        for register in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12, UC_ARM_REG_LR):
            uc.reg_write(register, 0xDEADBEEF)
        uc.reg_write(UC_ARM_REG_R0, 0xDEADBEEF if result is None else int(result) & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_PC, back)
        if self.while_working and self.stubs[address] == self.storage_file_open:
            self.stop = "working"
            uc.emu_stop()

    def stack_used(self):
        painted = bytes(self.uc.mem_read(STACK, self.stack_size))
        return self.stack_size - (len(painted) - len(painted.lstrip(PAINT)))

    # --- Memory helpers ---

    def u32(self, at):
        return struct.unpack("<I", self.uc.mem_read(at, 4))[0]

    def text(self, at):
        out = bytearray()
        while (byte := self.uc.mem_read(at + len(out), 1)[0]) != 0:
            out.append(byte)
        return out.decode()

    # --- Firmware stand-ins (named after the firmware functions) ---

    # Bookkeeping and rounding follow furi/core/memmgr_heap.c (pvPortMalloc) and memmgr.c (aligned_malloc)
    def malloc(self, size, *_):
        assert size, "malloc(0) halts the whole device"
        need = (size + 8 + 7) & ~7
        for i, (start, length) in enumerate(self.free_blocks):
            if length >= need:
                if length - need <= 16:
                    need = length
                self.free_blocks[i] = (start + need, length - need)
                self.blocks[start + 8] = (start, need)
                self.live += need
                self.peak = max(self.peak, self.live)
                self.uc.mem_write(start, bytes(need))
                return start + 8
        raise Crash("out of memory")

    def aligned_malloc(self, size, align, *_):
        offset = align - 1 + 4
        block = self.malloc(size + offset)
        self.blocks[(block + offset) & -align] = self.blocks.pop(block)
        return (block + offset) & -align

    def aligned_free(self, at, *_):
        self.free(at)

    # Standard C functions. The address may be invalid when the size is 0
    def memcpy(self, target, source, length, *_):
        if length:
            self.uc.mem_write(target, bytes(self.uc.mem_read(source, length)))
        return target

    memmove = memcpy

    def memset(self, target, value, length, *_):
        if length:
            self.uc.mem_write(target, bytes([value & 0xFF]) * length)
        return target

    def memcmp(self, a, b, length, *_):
        a, b = (bytes(self.uc.mem_read(p, length)) if length else b"" for p in (a, b))
        return (a > b) - (a < b)

    def free(self, at, *_):
        start, length = self.blocks.pop(at)
        self.live -= length
        self.uc.mem_write(start, b"\xdd" * length)  # makes use after free easier to find
        merged = []
        for block in sorted([*self.free_blocks, (start, length)]):
            if merged and merged[-1][0] + merged[-1][1] == block[0]:
                merged[-1] = (merged[-1][0], merged[-1][1] + block[1])
            else:
                merged.append(block)
        self.free_blocks = merged

    def furi_thread_get_current_id(self, *_):
        return 0x1234

    def furi_thread_flags_set(self, thread, flags, *_):
        assert thread == 0x1234
        self.flags |= flags
        return self.flags

    def furi_thread_flags_get(self, *_):
        return self.flags

    def furi_thread_flags_wait(self, flags, options, timeout, *_):
        self.stop = "wait"

    def furi_get_tick(self, *_):
        self.now += 1
        return self.now

    # flipperzero-rt checks on exit that no threads remain
    def furi_thread_enumerate(self, *_):
        return True

    def furi_thread_list_size(self, *_):
        return 0

    def furi_thread_get_appid(self, *_):
        return DATA_SYMBOL + 64  # empty string

    furi_thread_get_name = furi_thread_get_id = furi_thread_list_alloc = furi_thread_get_appid
    furi_thread_list_free = furi_thread_list_get_at = furi_log_print_format = furi_thread_get_appid

    def furi_delay_ms(self, milliseconds, *_):
        self.now += milliseconds + 1  # furi/core/kernel.c
        if self.in_nfc_thread:
            if self.leaves_while_waiting:
                self.field = False
            return
        assert self.usb == "fido", "waiting to send before opening the FIDO USB"
        if self.resume_at and self.now >= self.resume_at:
            self.resume_at = None
            self.drain()

    # NFC. Follows lib/nfc/nfc.c (nfc_worker_listener) and lib/toolbox/bit_buffer.c

    def bit_buffer_alloc(self, capacity, *_):
        at = self.firmware_top
        self.firmware_top += capacity + 7 & ~7
        self.buffers[at] = [0, capacity]
        return at

    def bit_buffer_free(self, buffer, *_):
        del self.buffers[buffer]

    def bit_buffer_get_data(self, buffer, *_):
        return buffer

    def bit_buffer_get_size_bytes(self, buffer, *_):
        return self.buffers[buffer][0]

    def bit_buffer_copy_bytes(self, buffer, data, size, *_):
        assert size <= self.buffers[buffer][1]
        self.uc.mem_write(buffer, bytes(self.uc.mem_read(data, size)))
        self.buffers[buffer][0] = size

    def contents(self, buffer):
        return bytes(self.uc.mem_read(buffer, self.buffers[buffer][0]))

    def iso14443_crc_append(self, kind, buffer, *_):
        assert kind == 0
        data = self.contents(buffer)
        assert len(data) + 2 <= self.buffers[buffer][1]
        self.uc.mem_write(buffer + len(data), crc_a(data))
        self.buffers[buffer][0] += 2

    def iso14443_crc_check(self, kind, buffer, *_):
        assert kind == 0
        data = self.contents(buffer)
        return len(data) > 2 and crc_a(data[:-2]) == data[-2:]

    def iso14443_crc_trim(self, buffer, *_):
        assert self.buffers[buffer][0] > 2
        self.buffers[buffer][0] -= 2

    def nfc_alloc(self, *_):
        assert self.nfc is None
        self.nfc = "alloc"
        return 0x500

    def nfc_config(self, nfc, mode, tech, *_):
        assert self.nfc == "alloc" and (mode, tech) == (1, 0)
        self.nfc = "config"

    def nfc_set_fdt_listen_fc(self, nfc, fdt, *_):
        assert fdt == 1172

    def nfc_iso14443a_listener_set_col_res_data(self, nfc, uid, length, atqa, *_):
        sak = self.u32(self.uc.reg_read(UC_ARM_REG_SP))
        assert self.nfc == "config"
        assert (length, bytes(self.uc.mem_read(atqa, 2)), sak) == (4, b"\x04\0", 0x20)
        assert self.uc.mem_read(uid, 1)[0] == 0x08
        return 0

    def nfc_start(self, nfc, function, context, *_):
        assert self.nfc == "config"
        self.nfc = (function, context)
        self.rx_buffer = self.bit_buffer_alloc(256)

    def nfc_listener_tx(self, nfc, buffer, *_):
        assert self.in_nfc_thread, "sending from outside the NFC thread"
        assert self.nfc_tx is None, "answering one frame twice"
        self.nfc_tx = self.contents(buffer)
        return 0

    def nfc_stop(self, *_):
        self.later, self.stop = lambda: self.nfc_event(NFC_USER_ABORT), "wait"

    def nfc_free(self, *_):
        self.bit_buffer_free(self.rx_buffer)
        self.nfc = None

    def furi_hal_nfc_field_is_present(self, *_):
        assert self.in_nfc_thread
        return self.field

    def nfc_event(self, kind, frame=b""):
        """The NFC thread calls a function of the app."""
        begin = self.now
        self.uc.mem_write(self.rx_buffer, frame)
        self.buffers[self.rx_buffer][0] = len(frame)
        self.uc.mem_write(SCRATCH_LOW, PAINT * (SCRATCH - SCRATCH_LOW))
        self.in_nfc_thread = True
        # An 8-byte struct is passed in r0 and r1
        command = self.invoke(self.nfc[0], kind, self.rx_buffer, self.nfc[1])
        self.in_nfc_thread = False
        # Leave room for transmission within the reader's timeout (77 ms at FWI 8, 309 ms at WTXM 4)
        assert self.now - begin <= (270 if frame[:1] == b"\xf2" else 60), self.now - begin
        painted = bytes(self.uc.mem_read(SCRATCH_LOW, SCRATCH - SCRATCH_LOW))
        Flipper.max_nfc_stack = max(Flipper.max_nfc_stack, len(painted.lstrip(PAINT)))
        return command

    def wrap_snprintf(self, buffer, size, form, first, *_):
        form, stack = self.text(form), self.uc.reg_read(UC_ARM_REG_SP)
        values = [first] + [self.u32(stack + 4 * i) for i in range(form.count("%") - 1)]
        kinds = [part.lstrip("0123456789")[0] for part in form.split("%")[1:]]
        values = [self.text(value) if kind == "s" else value for kind, value in zip(kinds, values)]
        text = (form % tuple(values)).encode()[: size - 1]
        self.uc.mem_write(buffer, text + b"\0")
        return len(text)

    def furi_record_open(self, *_):
        return 0x100

    def furi_record_close(self, *_):
        pass

    def notification_message(self, *_):
        self.vibrations += 1
        self.alerted = self.now

    sequence_single_vibro = None  # only the address is used

    def view_port_alloc(self, *_):
        return 0x200

    def view_port_draw_callback_set(self, _, function, context, *__):
        self.callbacks["draw"] = (function, context)

    def view_port_input_callback_set(self, _, function, context, *__):
        self.callbacks["input"] = (function, context)

    def view_port_update(self, *_):
        self.dirty = True

    gui_add_view_port = view_port_update
    view_port_free = view_port_enabled_set = furi_record_close
    gui_remove_view_port = furi_record_close

    def gui_view_port_send_to_front(self, *_):
        if self.keyboard:
            self.keyboard["front"] = False

    # The order of drawing. Drawing again in this order gives the picture on screen

    def draws(name, texts=0, extra=0):
        def draw(self, canvas, *args):
            stack = self.uc.reg_read(UC_ARM_REG_SP)
            args = list(args) + [self.u32(stack + 4 * i) for i in range(extra)]
            if texts:
                args[texts - 1] = self.text(args[texts - 1])
                self.screen.append(args[texts - 1])
            self.drawn.append((name, *args))

        return draw

    canvas_clear = draws("clear")
    canvas_set_color = draws("color")
    canvas_invert_color = draws("invert")
    canvas_set_font = draws("font")
    canvas_draw_box = draws("box", extra=1)
    canvas_draw_str = draws("str", texts=3)
    canvas_draw_str_aligned = draws("aligned", texts=5, extra=2)
    canvas_draw_xbm = draws("xbm", extra=2)
    elements_slightly_rounded_box = draws("rounded", extra=1)
    elements_scrollbar = draws("scrollbar")
    elements_button_left = draws("left", texts=1)
    elements_button_center = draws("center", texts=1)
    elements_button_right = draws("right", texts=1)

    def canvas_string_width(self, canvas, text, *_):
        return 5 * len(self.text(text))

    # The keyboard (TextInput and ViewHolder)

    def text_input_alloc(self, *_):
        return 0x500

    text_input_get_view = lambda self, text_input, *_: text_input

    def text_input_set_header_text(self, text_input, header, *_):
        assert not self.keyboard, "the previous keyboard still exists"
        self.keyboard = {"input": text_input, "header": header, "front": False}

    def text_input_set_result_callback(self, text_input, function, context, buffer, *_):
        self.keyboard |= {"save": (function, context), "buffer": buffer}
        self.keyboard["size"] = self.u32(self.uc.reg_read(UC_ARM_REG_SP))

    def text_input_free(self, text_input, *_):
        assert self.keyboard["input"] == text_input and "holder" not in self.keyboard
        self.keyboard = None

    def view_holder_alloc(self, *_):
        self.keyboard |= {"holder": 0x501, "view": 0}
        return 0x501

    def view_holder_set_back_callback(self, holder, function, context, *_):
        self.keyboard["leave"] = function, context

    view_holder_attach_to_gui = furi_record_close

    def view_holder_set_view(self, holder, view, *_):
        assert self.keyboard["holder"] == holder
        self.keyboard["view"], self.keyboard["front"] = view, bool(view)

    def view_holder_send_to_front(self, holder, *_):
        assert self.keyboard["view"]
        self.keyboard["front"] = True

    def view_holder_free(self, holder, *_):
        assert self.keyboard["view"] == 0, "freed while shown"
        del self.keyboard["holder"]

    def furi_hal_usb_get_config(self, *_):
        return 0x300

    def furi_hal_usb_set_config(self, interface, *_):
        if self.usb_locked:
            return False
        self.usb = {DATA_SYMBOL: "fido", 0x300: "original"}[interface]
        self.connected = self.usb == "fido"
        self.endpoint(NAK)
        return True

    def furi_hal_hid_u2f_set_callback(self, function, context, *_):
        self.callbacks["usb"] = (function, context)

    def furi_hal_hid_u2f_get_request(self, buffer, *_):
        if not self.inbox:
            return 0
        self.notified = False
        self.last_packet = self.now
        self.uc.mem_write(buffer, self.inbox.pop(0))
        return 64

    def furi_hal_hid_u2f_is_connected(self, *_):
        return self.connected

    def furi_hal_hid_u2f_send_response(self, buffer, length, *_):
        if not self.connected:
            return
        if not self.semaphore:
            raise Crash("the send waits forever")
        self.silence = max(self.silence, self.now - self.last_packet)
        self.last_packet = self.now
        self.outbox.append(bytes(self.uc.mem_read(buffer, length)))
        if not self.host_reads:
            self.semaphore = False
            self.endpoint(VALID)

    def furi_hal_random_fill_buf(self, buffer, length, *_):
        self.uc.mem_write(buffer, self.random(length))

    def furi_hal_bt_is_alive(self, *_):
        return True

    def furi_hal_crypto_enclave_ensure_key(self, slot, *_):
        assert slot == 11, "slots from 12 up must not be touched"
        return True

    def words(self, at, count):
        """Reads a uint8_t* as a uint32_t*.
        On a real device, instructions that read several words fault unless the address is 4-byte aligned."""
        assert at % 4 == 0, "not 4-byte aligned"
        return struct.unpack(f"<{count}I", self.uc.mem_read(at, 4 * count))

    def load_aes(self, key, iv):
        if self.aes:
            raise Crash("waits forever for the AES1 mutex it holds itself")
        self.aes = Aes1(key, self.words(iv, 4))
        return True

    def unload_aes(self):
        assert self.aes, "released a mutex it does not hold"
        self.aes = None
        return True

    def process_aes(self, source, target, length, decrypt=False):
        assert self.aes, "no key loaded"
        ok = False  # a length of 0 fails
        for i in range(0, length, 16):
            count = min(length - i, 16) // 4
            assert count, "furi_check"
            if self.aes_fails_after is not None:
                self.aes_fails_after -= 1
                if self.aes_fails_after < 0:
                    return False  # timed out. Nothing is written to the output
            words = self.words(source + i, count) + (0,) * (4 - count)
            out = struct.pack("<4I", *self.aes.process(words, decrypt))
            self.words(target + i, count)
            self.uc.mem_write(target + i, out[: 4 * count])
            ok = True
        return ok

    def furi_hal_crypto_enclave_load_key(self, slot, iv, *_):
        assert slot == 11
        return self.load_aes(struct.unpack(">8I", self.device_key), iv)

    def furi_hal_crypto_enclave_unload_key(self, slot, *_):
        return self.unload_aes()

    def furi_hal_crypto_load_key(self, key, iv, *_):
        return self.load_aes(self.words(key, 8), iv)

    def furi_hal_crypto_unload_key(self, *_):
        return self.unload_aes()

    def furi_hal_crypto_encrypt(self, source, target, length, *_):
        return self.process_aes(source, target, length)

    def furi_hal_crypto_decrypt(self, source, target, length, *_):
        return self.process_aes(source, target, length, decrypt=True)

    def storage_file_alloc(self, *_):
        handle = 0x1000 + len(self.handles)
        self.handles[handle] = None
        return handle

    def storage_file_free(self, handle, *_):
        self.handles[handle] = None

    def storage_fails(self):
        self.now += 5  # time for an SD read or write (an assumed value)
        self.storage_calls += 1
        failed = self.storage_calls - 1 in self.fail_at
        self.storage_error = FSE_NOT_READY if failed else FSE_OK
        return failed

    def changed_storage(self):
        if self.power_loss_after is not None:
            self.power_loss_after -= 1
            if self.power_loss_after < 0:
                raise PowerLoss

    def storage_file_open(self, handle, path, access, mode, *_):
        path = self.text(path)
        if access == 2:
            self.write_calls.append(self.storage_calls)
        if self.storage_fails():
            return False
        if path not in self.files if access == 1 else path.rsplit("/", 1)[0] not in self.directories:
            self.storage_error = FSE_NOT_EXIST
            return False
        self.handles[handle] = path
        if access == 2:
            self.files[path] = b""
            self.changed_storage()
        return True

    def storage_file_get_error(self, *_):
        return self.storage_error

    def storage_file_read(self, handle, buffer, length, *_):
        if self.storage_fails():
            return 0
        data = self.files[self.handles[handle]][:length]
        self.uc.mem_write(buffer, data)
        return len(data)

    def storage_file_write(self, handle, buffer, length, *_):
        data = bytes(self.uc.mem_read(buffer, length))
        self.files[self.handles[handle]] = data[: length // 2]
        self.write_calls.append(self.storage_calls)
        if self.storage_fails():
            return length // 2
        self.changed_storage()
        self.files[self.handles[handle]] = data
        self.changed_storage()
        return length

    def storage_file_sync(self, *_):
        self.write_calls.append(self.storage_calls)
        return not self.storage_fails()

    def storage_simply_mkdir(self, _, path, *__):
        self.directories.add(self.text(path))
        return True

    def storage_common_remove(self, _, path, *__):
        if self.storage_fails():
            return FSE_NOT_READY
        if self.files.pop(self.text(path), None) is None:
            return FSE_NOT_EXIST
        self.changed_storage()
        return FSE_OK

    def storage_dir_open(self, handle, path, *_):
        self.handles[handle] = iter(list(self.files))  # with no gaps, FAT also lists files in creation order
        return not self.storage_fails() and self.text(path) in self.directories

    def storage_dir_read(self, handle, info, name, length, *_):
        if self.storage_fails():
            return False
        path = next(self.handles[handle], None)
        if path is None:
            self.storage_error = FSE_NOT_EXIST
            return False
        self.uc.mem_write(name, path.rsplit("/", 1)[1].encode()[: length - 1] + b"\0")
        return True

    def storage_dir_close(self, *_):
        return True


class NfcDevice(CtapDevice):
    """A reader. ISO-DEP plays the PC side, and the APDUs follow pcsc.py in fido2."""

    capabilities = CAPABILITY.CBOR

    def __init__(self, flipper, polling=False, short=False):
        self.flipper, self.p1, self.short = flipper, 0x80 if polling else 0, short
        self.wtx = self.polls = 0
        self.select()

    def select(self):
        self.block = 0
        self.flipper.nfc_event(NFC_ACTIVATED)
        assert self.frame(b"\xe0\x80")[1:2] == b"\x78"
        assert self.apdu(bytes.fromhex("00a4040008a0000006472f000100")) == (b"FIDO_2_0", 0x9000)

    def frame(self, data):
        flipper, flipper.nfc_tx = self.flipper, None
        assert len(data) + 2 <= 256
        self.command = flipper.nfc_event(NFC_RX_END, data + crc_a(data))
        reply = flipper.nfc_tx
        flipper.run()
        assert reply and crc_a(reply[:-2]) == reply[-2:] and len(reply) <= 112
        return reply[:-2]

    def apdu(self, data):
        while len(data) > 253:
            assert self.frame(bytes([0x12 | self.block]) + data[:253]) == bytes([0xA2 | self.block])
            self.block ^= 1
            data = data[253:]
        reply, out = self.frame(bytes([0x02 | self.block]) + data), b""
        while True:
            if reply[0] == 0xF2:
                self.wtx += 1
                reply = self.frame(reply)
                continue
            assert reply[0] & 0xEF == 0x02 | self.block
            out += reply[1:]
            self.block ^= 1
            if not reply[0] & 0x10:
                return out[:-2], int.from_bytes(out[-2:])
            reply = self.frame(bytes([0xA2 | self.block]))

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        assert cmd == CTAPHID.CBOR
        if self.short:
            while len(data) > 250:
                assert self.apdu(bytes([0x90, 0x10, self.p1, 0, 250]) + data[:250]) == (b"", 0x9000)
                data = data[250:]
            reply, sw = self.apdu(bytes([0x80, 0x10, self.p1, 0, len(data)]) + data + b"\0")
        else:
            reply, sw = self.apdu(bytes([0x80, 0x10, self.p1, 0, 0]) + len(data).to_bytes(2) + data + b"\0\0")
        while sw != 0x9000:
            if sw == 0x9100:
                self.polls += 1
                assert reply in (b"\1", b"\2")
                reply, sw = self.apdu(bytes.fromhex("80110000000000"))
            elif sw == 0x6700:
                raise CtapError(CtapError.ERR.INVALID_LENGTH)
            else:
                assert sw >> 8 == 0x61, hex(sw)
                more, sw = self.apdu(bytes.fromhex("00c0000000"))
                reply += more
        return reply

    @classmethod
    def list_devices(cls):
        return iter(())


class Connection(CtapHidConnection):
    def __init__(self, flipper):
        self.flipper = flipper

    def write_packet(self, data):
        self.flipper.inbox.append(bytes(data).ljust(64, b"\0"))
        self.flipper.run()

    def read_packet(self):
        return self.flipper.outbox.pop(0)

    def close(self):
        pass


def connect_usb(flipper):
    device = CtapHidDevice(HidDescriptor("emulator", 0x0483, 0x5741, 64, 64, "U2F Token", None), Connection(flipper))
    return Ctap2(device)


connect = connect_usb  # test_nfc_heaviest switches this to NFC

RP = {"id": "example.com", "name": "Example"}
USER = {"id": b"user-1", "name": "alice", "displayName": "Alice"}
PARAMS = [{"type": "public-key", "alg": -7}]
HASH = b"\x11" * 32


def register(ctap, user=USER, rk=False, **kwargs):
    attestation = ctap.make_credential(HASH, RP, user, PARAMS, options={"rk": rk} if rk else None, **kwargs)
    credential = attestation.auth_data.credential_data
    assert credential.public_key[3] == ES256.ALGORITHM
    # Self attestation: signed with the registered key itself
    credential.public_key.verify(attestation.auth_data + HASH, attestation.att_stmt["sig"])
    return credential


def allow(credential):
    return [{"type": "public-key", "id": credential.credential_id}]


def login(ctap, credential, **kwargs):
    assertion = ctap.get_assertion(RP["id"], HASH, allow(credential), **kwargs)
    assertion.verify(HASH, credential.public_key)
    return assertion


def ssh_register(ctap, site="ssh:", **kwargs):
    """The same request as ssh-keygen -t ecdsa-sk (sk-usbhid.c). The user ID is always 0."""
    user = {"id": bytes(32), "name": "openssh", "displayName": "openssh"}
    attestation = ctap.make_credential(HASH, {"id": site}, user, PARAMS, **kwargs)
    attestation.auth_data.credential_data.public_key.verify(attestation.auth_data + HASH, attestation.att_stmt["sig"])
    return attestation.auth_data.credential_data


def ssh_login(ctap, credential, site="ssh:", **kwargs):
    assertion = ctap.get_assertion(site, HASH, allow(credential), **kwargs)
    assertion.verify(HASH, credential.public_key)
    assert assertion.credential["id"] == credential.credential_id and not assertion.user
    return assertion


def raises(code, action, *args, **kwargs):
    try:
        action(*args, **kwargs)
    except CtapError as error:
        assert error.code == code, f"{error.code!r} != {code!r}"
        return
    raise AssertionError(f"did not give {code!r}")


# --- Tests ---


def test_register_and_login():
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    assert flipper.usb == "fido"
    assert "FIDO_2_1" in ctap.info.versions and ctap.info.max_msg_size == 2048, ctap.info
    credential = register(ctap)
    assert flipper.asked == ["Register? via USB"]
    first = login(ctap, credential)
    second = login(ctap, credential)
    assert second.auth_data.counter > first.auth_data.counter
    assert flipper.quit() == 0 and flipper.usb == "original" and flipper.live == 0, flipper.live
    # Still works after a restart
    assert login(connect(Flipper(files)), credential).auth_data.counter > second.auth_data.counter


def test_user_decides():
    flipper = Flipper({})
    ctap = connect(flipper)
    credential = register(ctap)
    flipper.button = KEY_BACK
    raises(CtapError.ERR.OPERATION_DENIED, login, ctap, credential)
    flipper.button = None
    raises(CtapError.ERR.USER_ACTION_TIMEOUT, login, ctap, credential)
    # A button pressed on the home screen does not count for the next approval
    flipper.is_ready()
    flipper.press(KEY_OK)
    raises(CtapError.ERR.USER_ACTION_TIMEOUT, login, ctap, credential)
    # An OK pressed before the approval screen appears does not approve, even if released afterwards
    flipper.while_working = lambda f: f.press(KEY_OK, [TYPE_PRESS])
    flipper.button = lambda f: f.press(KEY_OK, [TYPE_SHORT])
    raises(CtapError.ERR.USER_ACTION_TIMEOUT, login, ctap, credential)
    assert flipper.while_working is None
    # An OK sent remotely, for example over Bluetooth, does not approve
    flipper.button = lambda f: f.press(KEY_OK, remote=True)
    raises(CtapError.ERR.USER_ACTION_TIMEOUT, login, ctap, credential)
    # Cancelled by the PC
    flipper.button = lambda f: f.inbox.append(ctap.device._channel_id.to_bytes(4) + bytes([CTAPHID_CANCEL] + [0] * 59))
    raises(CtapError.ERR.KEEPALIVE_CANCEL, login, ctap, credential)
    # Waiting ends even when the 32-bit clock wraps
    flipper.button, flipper.now = None, 2**32 - 3000
    raises(CtapError.ERR.USER_ACTION_TIMEOUT, login, ctap, credential)
    assert flipper.redraw()[0] == "Timed out", (flipper.redraw(), flipper.now)
    # Returns to the list opened with an OK along the way
    assert not flipper.is_ready() and flipper.redraw()[0] == "No keys yet"


def test_client_disappears():
    """If the program on the PC ends while waiting for approval, the app does not hang and takes the next request."""
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    credential = register(ctap)

    def vanish(f):
        f.host_reads, f.button = False, None

    def request():
        flipper.button = vanish
        before = flipper.now
        try:
            login(ctap, credential)
            raise AssertionError("a response was delivered")
        except IndexError:  # no response packet
            pass
        assert flipper.now - before < 2000 and flipper.redraw()[0] == "Canceled" and flipper.is_ready()
        flipper.button = KEY_OK

    # The next program sends a request and starts reading a little late
    request()
    flipper.outbox.clear()
    flipper.resume_at = flipper.now + 50
    login(ctap, credential)
    # Unplugging and replugging the cable also works
    request()
    flipper.plug(False)
    flipper.plug(True)
    flipper.host_reads = True
    flipper.outbox.clear()
    login(ctap, credential)
    # Processing the rest of a request while unplugged does not hang the next connection
    flipper.button = lambda f: (f.plug(False), f.press(KEY_OK))
    try:
        login(ctap, credential)
        raise AssertionError("a response was delivered")
    except IndexError:
        pass
    flipper.plug(True)
    flipper.outbox.clear()
    flipper.button = KEY_OK
    login(ctap, credential)
    request()
    assert flipper.quit() == 0


def test_pin_and_passkeys():
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    ClientPin(ctap, PinProtocolV2()).set_pin("1234")
    permissions = ClientPin.PERMISSION.MAKE_CREDENTIAL | ClientPin.PERMISSION.GET_ASSERTION
    for protocol in (PinProtocolV1(), PinProtocolV2()):
        pin = ClientPin(ctap, protocol)
        raises(CtapError.ERR.PIN_INVALID, pin.get_pin_token, "9999", permissions, RP["id"])
        token = pin.get_pin_token("1234", permissions, RP["id"])
        auth = {"pin_uv_param": protocol.authenticate(token, HASH), "pin_uv_protocol": protocol.VERSION}
        user = {**USER, "id": b"passkey-%d" % protocol.VERSION}
        credential = register(ctap, user, rk=True, **auth)
        token = pin.get_pin_token("1234", permissions, RP["id"])
        auth["pin_uv_param"] = protocol.authenticate(token, HASH)
        assert login(ctap, credential, **auth).auth_data.is_user_verified()

    ctap = connect(Flipper(files))
    pin = ClientPin(ctap, PinProtocolV2())
    token = pin.get_pin_token("1234", ClientPin.PERMISSION.CREDENTIAL_MGMT)
    manager = CredentialManagement(ctap, PinProtocolV2(), token)
    rp_hash = manager.enumerate_rps()[0][CredentialManagement.RESULT.RP_ID_HASH]
    stored = manager.enumerate_creds(rp_hash)
    assert {c[CredentialManagement.RESULT.USER]["id"] for c in stored} == {b"passkey-1", b"passkey-2"}
    manager.delete_cred(stored[0][CredentialManagement.RESULT.CREDENTIAL_ID])
    assert len(manager.enumerate_creds(rp_hash)) == 1


def test_pin_retries_survive_restart():
    files = {}
    ClientPin(connect(Flipper(files))).set_pin("1234")
    for attempt in range(8):
        pin = ClientPin(connect(Flipper(files)))
        assert pin.get_pin_retries()[0] == 8 - attempt
        last = attempt == 7
        raises(CtapError.ERR.PIN_BLOCKED if last else CtapError.ERR.PIN_INVALID, pin.get_pin_token, "0000")
    raises(CtapError.ERR.PIN_BLOCKED, ClientPin(connect(Flipper(files))).get_pin_token, "1234")


def test_reset():
    files = {}
    ctap = connect(Flipper(files))
    credential = register(ctap)
    flipper = ctap.device._connection.flipper
    ctap.reset()
    assert flipper.asked == ["Register? via USB", "Erase ALL? via USB"] and not files
    raises(CtapError.ERR.NO_CREDENTIALS, login, ctap, credential)
    late = Flipper(files)
    late.now += 11_000
    raises(CtapError.ERR.NOT_ALLOWED, connect(late).reset)


def test_storage_is_bound_to_device():
    files = {}
    login(ctap := connect(Flipper(files)), register(ctap))
    other = Flipper(dict(files), device_key=b"E" * 32)
    assert other.redraw()[0] == "Storage error" and other.usb == "original"
    assert other.quit() == 1
    # Swapping in the contents of another key is not accepted either
    directory = DIRECTORY + "/"
    assert set(files) == {directory + name for name in ("07fe", "07fe~", "07ff", "07ff~")}
    swapped = {**files, directory + "07fe": files[directory + "07ff"], directory + "07fe~": files[directory + "07ff"]}
    assert Flipper(swapped).redraw()[0] == "Storage error"


def prepared():
    """An SD card with one ordinary key and one passkey, and the ordinary key."""
    files = {}
    ctap = connect(Flipper(files))
    credential = register(ctap)
    register(ctap, rk=True)
    return files, credential


def interrupted(files, action, **options):
    """Cuts the power during action. Returns True if it ran to the end."""
    try:
        action(connect(Flipper(files, **options)))
    except PowerLoss:
        return False
    return True


def test_power_loss_never_loses_keys():
    """Wherever the power is cut while changing the SD card, even twice in a row, the app starts without losing keys."""
    original, credential = prepared()
    second = {**USER, "id": b"user-2"}
    for name, action in {
        "sign-in": lambda ctap: login(ctap, credential),
        "registration": lambda ctap: register(ctap, second, rk=True),
        "PIN": lambda ctap: ClientPin(ctap).set_pin("1234"),
    }.items():
        for first in range(100):
            files = dict(original)
            if interrupted(files, action, power_loss_after=first):
                break
            for again in range(100):
                twice = dict(files)
                if interrupted(twice, lambda ctap: login(ctap, credential), power_loss_after=again):
                    break
                login(connect(Flipper(twice)), credential)
            else:
                raise AssertionError("does not finish")
            assert again > 0 and all(path + "~" in twice for path in twice if path[-1] != "~"), (name, first)
        assert first >= 6, (name, first)


def test_reset_leaves_nothing():
    """A reset never reports success with keys left behind, whether the power is cut or the SD card fails partway."""
    original, old = prepared()
    for first in range(100):
        files = dict(original)
        if interrupted(files, lambda ctap: ctap.reset(), power_loss_after=first):
            break
        finished = interrupted(files, lambda ctap: None)
        assert finished
        # If the completion mark was written, erasing continues from there. Otherwise everything remains
        assert not files or all(files.get(path) == data for path, data in original.items()), (first, sorted(files))
    assert first >= 8 and not files
    begin, flipper = startup_calls(original), Flipper(dict(original))
    connect(flipper).reset()
    end = flipper.storage_calls
    for fail_at in [*range(begin, begin + 30), *range(begin + 30, end - 8, 29), *range(end - 8, end + 1)]:
        files = dict(original)
        flipper, ctap = Flipper(files, fail_at=(fail_at,)), None
        try:
            ctap = connect(flipper)
            ctap.reset()
        except CtapError:
            if not ctap:
                continue
            # Either nothing was erased, or the next start erases the rest. Keys registered before that are kept
            rk = fail_at % 2 == 0
            try:
                credential = register(ctap, rk=rk)
            except CtapError:
                try:
                    login(ctap, old)
                except CtapError:
                    pass
                else:
                    raise AssertionError(f"signed in although an erase was unfinished: {fail_at}")
                assert Flipper(files).redraw()[0] in IDLE
                assert not files or all(files.get(path) == data for path, data in original.items()), fail_at
            else:
                login(connect(Flipper(files)), credential)
            continue
        assert not files, (fail_at, sorted(files))
    # Erasing finishes even if an unfinished SD card has broken values
    files = dict(original)
    assert not interrupted(files, lambda ctap: ctap.reset(), power_loss_after=6)
    for path in files:
        if "/0014" not in path:
            files[path] = b"broken"
    assert Flipper(files).redraw()[0] in IDLE and not files, sorted(files)


def test_reset_ignores_listing():
    """Does not report success with keys left, even if a failed read looks like the end of a listing
    (storage_ext_dir_read in storage_ext.c)."""
    files, _ = prepared()
    flipper = Flipper(files)
    ctap = connect(flipper)

    def nothing(*_):
        flipper.storage_error = FSE_NOT_EXIST
        return False

    replace_stub(flipper, "storage_dir_read", nothing)
    ctap.reset()
    assert not files, sorted(files)


def replace_stub(flipper, name, function):
    old = getattr(flipper, name)
    flipper.stubs = {at: function if stub == old else stub for at, stub in flipper.stubs.items()}


def startup_calls(files):
    return Flipper(dict(files)).storage_calls


def test_failed_write_does_not_take_effect():
    """A registration rejected because saving failed does not turn up as a passkey later."""
    original, _ = prepared()
    second = {**USER, "id": b"user-2"}
    late = 0
    for fail_at in range(startup_calls(original), 1000):
        files = dict(original)
        flipper = Flipper(files, fail_at=(fail_at,))
        try:
            register(connect(flipper), second, rk=True)
            stored = True
        except CtapError:
            # OpenSK also reads after saving a passkey. Only a failure there is rejected with the passkey already saved
            stored = f"{DIRECTORY}/06a5" in files
            late += stored
        found = connect(Flipper(files)).get_assertion(RP["id"], HASH)
        assert found.user["id"] == (second if stored else USER)["id"], fail_at
        if flipper.storage_calls <= fail_at:
            break
    assert late <= 2, late


def test_index_follows_card():
    """The index follows the SD card, and does not block later registrations or deletions after a failure."""
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    old = register(ctap, rk=True)
    left = ctap.get_info().remaining_disc_creds
    new = register(ctap, rk=True)  # same user, so it replaces the old one
    assert ctap.get_info().remaining_disc_creds == left
    raises(CtapError.ERR.NO_CREDENTIALS, login, ctap, old)
    login(ctap, new)

    # Saving fails, and so does restoring
    calls = len(flipper.write_calls)
    register(ctap, rk=True)
    steps = len(flipper.write_calls) - calls
    for user in (USER, {**USER, "id": b"user-2"}):
        for step in range(steps):
            copy = dict(files)
            flipper = Flipper(copy)
            ctap = connect(flipper)
            dry = Flipper(dict(copy))
            register(connect(dry), user, rk=True)
            first = dry.write_calls[-steps:][step]
            flipper.fail_at = (first, first + 1)
            raises(0xF3, register, ctap, user, rk=True)
            shown = ctap.get_assertion(RP["id"], HASH)
            ctap.get_assertion(RP["id"], HASH, [shown.credential])
            attempts = 0
            while True:  # may be rejected once, when the mismatch is noticed
                attempts += 1
                try:
                    register(ctap, {**USER, "id": b"user-3"}, rk=True)
                    break
                except CtapError:
                    assert attempts == 1, (user["id"], step)


def test_two_failures_never_lose_keys():
    """If saving fails again while restoring or right after, the app still starts without losing keys."""
    original, credential = prepared()
    login(connect(Flipper(original)), credential)
    flipper = Flipper(dict(original))
    login(connect(flipper), credential)
    assert len(flipper.write_calls) == 6, flipper.write_calls  # open, write and commit, for the backup and the main copy

    def try_login(flipper):
        try:
            login(connect(flipper), credential)
        except (CtapError, PowerLoss):
            pass

    for first in flipper.write_calls:
        for second in range(1, 8):
            files = dict(original)
            try_login(Flipper(files, fail_at=(first, first + second)))
            login(connect(Flipper(files)), credential)

            files = dict(original)
            try_login(Flipper(files, fail_at=(first,), power_loss_after=second - 1))
            login(connect(Flipper(files)), credential)

            files = dict(original)
            flipper = Flipper(files, fail_at=(first, first + 1))
            try_login(flipper)
            flipper.power_loss_after = second - 1
            try_login(flipper)
            login(connect(Flipper(files)), credential)


def test_damaged_files():
    original, credential = prepared()
    for path in [path for path in original if path[-1] != "~"]:
        for damaged in ({}, {path: b"broken"}):
            files = {other: data for other, data in original.items() if other != path} | damaged
            login(connect(Flipper(files)), credential)
            assert files[path]
    # An SD failure at startup gives an error screen or normal operation.
    # Only rereads inside OpenSK (the first 2 of the 4 that read settings) may halt
    calls = startup_calls(original)
    for fail_at in {*range(calls)} - {calls - 6, calls - 5}:
        assert Flipper(dict(original), fail_at=(fail_at,)).redraw()[0] in ("Storage error", *IDLE)

    # If the listing cannot be read, do not assume that there are no keys
    def unreadable(self, *_):
        self.storage_error = FSE_NOT_READY
        return False

    with patch.object(Flipper, "storage_dir_read", unreadable):
        assert Flipper(dict(original)).redraw()[0] == "Storage error"


def test_swapped_card():
    """Does not overwrite keys on an SD card that was swapped in after startup."""
    card, _ = prepared()
    files = {}
    ctap = connect(Flipper(files))
    files.update(card)
    raises(0xF3, register, ctap, {**USER, "id": b"user-2"}, rk=True)  # HARDWARE_ERROR
    assert connect(Flipper(files)).get_assertion(RP["id"], HASH).user["id"] == USER["id"]


def test_listing_cut_short():
    """If the listing at startup looks cut short, does not overwrite the keys it did not see."""
    files, _ = prepared()
    before = dict(files)

    def nothing(self, *_):
        self.storage_error = FSE_NOT_EXIST
        return False

    with patch.object(Flipper, "storage_dir_read", nothing):
        ctap = connect(Flipper(files))
    second = {**USER, "id": b"user-2"}
    raises(0xF3, register, ctap, second, rk=True)
    register(ctap, second, rk=True)
    assert all(files[path] == data for path, data in before.items())
    assert connect(Flipper(files)).get_assertion(RP["id"], HASH).number_of_credentials == 2


def test_usb_busy():
    flipper = Flipper({}, usb_locked=True)
    assert flipper.redraw()[0] == "USB is busy"
    assert flipper.quit() == 1


def test_garbage_does_not_crash():
    flipper = Flipper({})
    ctap = connect(flipper)
    for payload in (
        b"",
        b"\x01",
        b"\x01\xff",
        b"\x01" + b"\x81" * 200,
        b"\x02\xbf",
        b"\x01" + os.urandom(2000),
        b"\x01" + b"\x9b" + b"\xff" * 8,
    ):
        response = ctap.device.call(0x10, payload)
        assert response[0] != 0
    raises(CtapError.ERR.INVALID_LENGTH, ctap.device.call, 0x10, bytes(2049))
    # Packed with small elements
    nested = b"\x81\x81\x81\x00"
    for head, items, code in (
        (b"\x99\x01\xff", 511, CtapError.ERR.LIMIT_EXCEEDED),
        (b"\x98\x3f", 63, CtapError.ERR.CBOR_UNEXPECTED_TYPE),
    ):
        response = ctap.device.call(0x10, b"\x01" + head + nested * items)
        assert response == bytes([code]), response
    text = b"\x01\xa1\x01\x59\x04\x00" + bytes(1024)  # the contents of a long string are not counted as elements
    assert ctap.device.call(0x10, text) != bytes([CtapError.ERR.LIMIT_EXCEEDED])
    register(ctap)


def test_full_storage():
    """Registers passkeys up to the limit and sends the largest requests. This uses the most memory."""
    files = {}
    flipper = Flipper(files)
    ClientPin(connect_usb(flipper)).set_pin("1234")  # cannot be set over NFC
    ctap = connect(flipper)
    user = {"name": "n" * 64, "displayName": "d" * 64}
    pin = ClientPin(ctap, PinProtocolV2())

    def register_passkey(i):
        token = pin.get_pin_token("1234", ClientPin.PERMISSION.MAKE_CREDENTIAL, RP["id"])
        auth = {"pin_uv_param": pin.protocol.authenticate(token, HASH), "pin_uv_protocol": 2}
        return register(ctap, {**user, "id": bytes([i]) * 64}, rk=True, extensions={"hmac-secret": True}, **auth)

    for i in range(64):
        credential = register_passkey(i)
    raises(CtapError.ERR.KEY_STORE_FULL, register_passkey, 64)
    assert ctap.info.max_creds_in_list == 5
    ids = [{"type": "public-key", "id": os.urandom(241)} for _ in range(4)] + allow(credential)
    ctap.get_assertion(RP["id"], HASH, ids)
    states = []
    ctap.get_assertion(RP["id"], HASH, options={"up": False}, on_keepalive=states.append)  # choose among 64
    # "Processing", not "waiting for approval" (2). Over NFC there is no status; the wait is extended
    assert states == ([1] if isinstance(ctap.device, CtapHidDevice) else [])
    token = pin.get_pin_token("1234", ClientPin.PERMISSION.LARGE_BLOB_WRITE)
    blobs = LargeBlobs(ctap, pin.protocol, token)
    blobs.put_blob(b"k" * 32, os.urandom(3900))
    assert len(blobs.get_blob(b"k" * 32)) == 3900
    # A long registration arrives during a write (with the received part still held). A PIN request in between would cancel the write
    both = ClientPin.PERMISSION.LARGE_BLOB_WRITE | ClientPin.PERMISSION.MAKE_CREDENTIAL
    token = pin.get_pin_token("1234", both, RP["id"])
    part, length = os.urandom(900), 4092
    message = b"\xff" * 32 + b"\x0c\0" + bytes(4) + hashlib.sha256(part).digest()
    ctap.large_blobs(
        0, set=part, length=length, pin_uv_param=pin.protocol.authenticate(token, message), pin_uv_protocol=2
    )
    auth = {"pin_uv_param": pin.protocol.authenticate(token, HASH), "pin_uv_protocol": 2}
    extensions = {"hmac-secret": True, "credBlob": bytes(32), "credProtect": 2}
    others = [{"type": "public-key", "id": os.urandom(241)} for _ in range(5)]
    long = {**user, "id": bytes(64), "displayName": "d" * 372}
    register(ctap, long, exclude_list=others, extensions=extensions, **auth)
    # Firefox on Linux gives up after 2 seconds without a response
    assert flipper.silence < 1000, flipper.silence
    flipper = Flipper(files)
    assert flipper.redraw()[0] in IDLE
    connect(flipper).reset()
    assert not files and flipper.silence < 1000, (sorted(files), flipper.silence)


OP_SHA, OP_HMAC, OP_HKDF, OP_ENCRYPT, OP_DECRYPT, OP_SIGN = range(1, 7)


def known_answers(requests, **options):
    """Computes a list of (operation, key, IV, data, info) in one run of tests/kat.rs."""
    layout, argument = "<I32s16s80sII", b""
    for operation, key, iv, data, info in requests:
        data += info
        argument += struct.pack(layout, operation, key, iv, b"", len(info), len(data)) + data + bytes(-len(data) % 4)
    kat = Flipper({}, fap=KAT, argument=argument + bytes(struct.calcsize(layout)), **options)
    assert kat.exit_code == 0
    at, results = ARGUMENT, []
    for operation, _, _, data, info in requests:
        output = bytes(kat.uc.mem_read(at + 52, 80))
        at += struct.calcsize(layout)
        results.append(bytes(kat.uc.mem_read(at, len(data))) if operation in (OP_ENCRYPT, OP_DECRYPT) else output)
        size = len(data + info)
        at += size + -size % 4
    return results


def test_known_answers():
    """Checks AES-CBC, SHA-256, HMAC and HKDF with the standards' test values, and how k is made with another implementation."""
    check_aes_model()
    subprocess.run(
        ["mise", "exec", "--", "cargo", "build", "--release", "--example", "kat"], cwd=FAP.parents[3], check=True
    )
    x = bytes.fromhex
    requests, expected = [], []

    def add(operation, result, key=b"", iv=b"", data=b"", info=b""):
        requests.append((operation, key, iv, data, info))
        expected.append(result)

    # NIST SP 800-38A F.2.5 / F.2.6
    key, iv = x("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"), bytes(range(16))
    plain = x(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
        "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
    )
    sealed = x(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
        "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
    )
    add(OP_ENCRYPT, sealed, key, iv, plain)
    add(OP_DECRYPT, plain, key, iv, sealed)
    add(OP_DECRYPT, b"", key, iv)
    # The FIPS 180-4 examples, and lengths where the padding crosses a block boundary
    add(OP_SHA, x("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), data=b"abc")
    message = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    add(OP_SHA, x("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), data=message)
    for length in (0, 1, 55, 56, 63, 64, 65, 119, 120, 4096):
        add(OP_SHA, hashlib.sha256(b"a" * length).digest(), data=b"a" * length)
    # RFC 4231 cases 1-4, 6 and 7. OpenSK keys are 32 bytes; HMAC pads short keys with 0 and hashes long keys first
    for key, data, mac in (
        (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (b"\xaa" * 20, b"\xdd" * 50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        (bytes(range(1, 26)), b"\xcd" * 50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
        (
            hashlib.sha256(b"\xaa" * 131).digest(),
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        ),
        (
            hashlib.sha256(b"\xaa" * 131).digest(),
            b"This is a test using a larger than block-size key and a larger than block-size data. "
            b"The key needs to be hashed before being used by the HMAC algorithm.",
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        ),
    ):
        add(OP_HMAC, x(mac), key, data=data)
    # The first 32 bytes of RFC 5869 A.1-A.3. The 80-byte salt is an HMAC key, so it is hashed first
    for salt, ikm, info, okm in (
        (
            bytes(range(13)),
            b"\x0b" * 22,
            bytes(range(0xF0, 0xFA)),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
        ),
        (
            hashlib.sha256(bytes(range(0x60, 0xB0))).digest(),
            bytes(range(80)),
            bytes(range(0xB0, 0x100)),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c",
        ),
        (b"", b"\x0b" * 22, b"", "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"),
    ):
        add(OP_HKDF, x(okm), salt, data=ikm, info=info)
    results = known_answers(requests)
    for request, result, value in zip(requests, results, expected, strict=True):
        assert result[: len(value)] == value, request

    # Signing. With fixed randomness, r = (kG).x shows that k = HMAC(private key, random || SHA-256(message)).
    # Inside p256.s, both the private key and k have the low byte first
    key = bytes(range(1, 33))
    secret = ec.derive_private_key(int.from_bytes(key), ec.SECP256R1())
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    for message in (b"", b"message", b"m" * 200):
        for noise in (b"\x5a", b"\0"):  # even if the random source breaks and repeats, k differs between messages
            [result] = known_answers([(OP_SIGN, key, b"", message, b"")], random=lambda size: noise * size)
            der = result[: 2 + result[1]]
            secret.public_key().verify(der, message, ec.ECDSA(hashes.SHA256()))
            mac = hmac.digest(key[::-1], noise * 32 + hashlib.sha256(message).digest(), "sha256")
            point = ec.derive_private_key(int.from_bytes(mac, "little"), ec.SECP256R1()).public_key().public_numbers()
            assert decode_dss_signature(der)[0] == point.x % order


READERS = {}, {"polling": True}, {"short": True}, {"short": True, "polling": True}


def leaves(flipper):
    """The phone moves away."""
    flipper.nfc_event(NFC_FIELD_OFF)


def leaves_unnoticed(flipper):
    """Leaves while the app returns a waiting time extension. The firmware discards FieldOff when it transmits."""
    flipper.nfc_tx, flipper.leaves_while_waiting = None, True
    assert flipper.nfc_event(NFC_RX_END, b"\xf2\4" + crc_a(b"\xf2\4")) == NFC_SLEEP and flipper.nfc_tx is None
    flipper.field, flipper.leaves_while_waiting, flipper.button = True, False, None


def test_nfc():
    for options in READERS:
        files = {}
        flipper = Flipper(files)
        device = NfcDevice(flipper, **options)
        ctap = Ctap2(device)
        assert ctap.info.transports == ["usb", "nfc"]
        assert "clientPin" not in ctap.info.options  # without a PIN, the item is left out over NFC
        usb = connect(flipper)
        assert usb.info.options["clientPin"] is False
        ClientPin(usb, PinProtocolV2()).set_pin("1234")
        ctap = Ctap2(device)
        assert ctap.info.options["clientPin"] is True
        raises(CtapError.ERR.PUAT_REQUIRED, register, ctap, rk=True)
        pin = ClientPin(ctap, PinProtocolV2())
        permissions = ClientPin.PERMISSION.MAKE_CREDENTIAL | ClientPin.PERMISSION.GET_ASSERTION
        token = lambda: pin.get_pin_token("1234", permissions, RP["id"])
        auth = lambda: {"pin_uv_param": pin.protocol.authenticate(token(), HASH), "pin_uv_protocol": 2}
        credential = register(ctap, rk=True, **auth())
        assert login(ctap, credential, **auth()).auth_data.is_user_verified()
        assert flipper.asked == []  # tapping alone approves
        assert flipper.vibrations == 2
        assert bool(device.wtx) != bool(device.polls)
        # Send a list of 5 keys (1.4 KB)
        many = [{"type": "public-key", "id": bytes([i]) * 270} for i in range(4)] + allow(credential)
        ctap.get_assertion(RP["id"], HASH, many).verify(HASH, credential.public_key)
        # The same key also works over USB
        login(connect(flipper), credential)
        flipper.nfc_tx = None
        assert flipper.nfc_event(NFC_RX_END, b"\xc2" + crc_a(b"\xc2")) == NFC_SLEEP and flipper.nfc_tx[:1] == b"\xc2"
        assert flipper.quit() == 0 and flipper.live == 0 and flipper.nfc is None and not flipper.buffers
        # Tapping alone does not erase everything
        for button, error in (KEY_BACK, CtapError.ERR.OPERATION_DENIED), (None, CtapError.ERR.USER_ACTION_TIMEOUT):
            flipper = Flipper(files)
            flipper.button = button
            ctap = Ctap2(NfcDevice(flipper, **options))
            raises(error, ctap.reset)
            login(ctap, credential)
        flipper = Flipper(files)
        Ctap2(NfcDevice(flipper, **options)).reset()
        assert flipper.asked == ["Erase ALL? via NFC"] and not files


def test_nfc_reader_leaves():
    files = {}
    ctap = Ctap2(NfcDevice(Flipper(files)))
    credential = register(ctap, rk=True)
    register(ctap, {"id": b"user-2", "name": "bob"}, rk=True)

    def abandoned(how=leaves):
        """Leaves while waiting for approval to erase everything."""
        flipper = Flipper(files)
        device = NfcDevice(flipper)
        ctap = Ctap2(device)
        flipper.button, begin = how, flipper.now
        try:
            ctap.reset()
        except AssertionError:
            pass
        else:
            raise SystemExit("answered although the reader had left")
        flipper.button = KEY_OK
        assert flipper.redraw()[0] in IDLE
        assert flipper.now - begin < 5000, "still waiting for approval after the reader left"
        return flipper, device, ctap

    for how in (leaves, leaves_unnoticed):
        flipper, device, ctap = abandoned(how)
        device.select()
        login(ctap, credential)
    # An unfinished exchange can continue with the same peer, but does not pass to the next one
    for left in (False, True):
        assert ctap.get_assertion(RP["id"], HASH).number_of_credentials == 2
        if left:
            leaves(flipper)
            device.select()
            raises(CtapError.ERR.NOT_ALLOWED, ctap.get_next_assertion)
        else:
            ctap.get_next_assertion()
    # No memory is leaked when the app ends with a response that was never picked up
    flipper = abandoned()[0]
    assert flipper.quit() == 0 and flipper.live == 0, flipper.live


def test_nfc_and_usb_together():
    """A request arrives on one transport while the other waits for approval."""
    flipper = Flipper({})
    device = NfcDevice(flipper)
    nfc, usb = Ctap2(device), connect(flipper)
    credential = register(usb)

    def nfc_interrupts(_):
        flipper.button = KEY_OK
        get_info = bytes([0x02 | device.block]) + b"\x80\x10\0\0\1\4\0"
        for data in (get_info, b"\xf2\4", b"\xf2\4"):  # keep it waiting for the full time
            flipper.nfc_tx = None
            flipper.nfc_event(NFC_RX_END, data + crc_a(data))
            assert flipper.nfc_tx[:1] == b"\xf2"

    flipper.button = nfc_interrupts
    login(usb, credential)
    # After the USB response, the waiting NFC request is answered
    assert device.frame(b"\xf2\4")[1] == 0
    leaves(flipper)
    device.select()

    login(nfc, credential)
    assert flipper.quit() == 0 and flipper.live == 0
    flipper = Flipper({})
    nfc, usb = Ctap2(NfcDevice(flipper)), connect(flipper)

    # A USB request during an NFC approval is rejected, and its cancel does not affect NFC
    def usb_interrupts(_):
        flipper.button = KEY_OK
        channel = usb.device._channel_id.to_bytes(4)
        for packet in (b"\x90\0\1\4", bytes([CTAPHID_CANCEL, 0, 0])):
            flipper.inbox.append((channel + packet).ljust(64, b"\0"))

    flipper.button = usb_interrupts
    nfc.reset()
    assert [packet[4:8] for packet in flipper.outbox] == [b"\xbf\0\1\6"] * 2, flipper.outbox
    flipper.outbox.clear()
    register(usb)
    assert flipper.quit() == 0 and flipper.live == 0


def nfc_post(flipper, device, request):
    """Goes as far as handing over the request. The main thread does not run yet."""
    apdu = b"\x80\x10\0\0\0" + len(request).to_bytes(2) + request + b"\0\0"
    while apdu:
        block, apdu = apdu[:253], apdu[253:]
        data = bytes([(0x12 if apdu else 0x02) | device.block]) + block
        flipper.nfc_tx = None
        flipper.nfc_event(NFC_RX_END, data + crc_a(data))
        device.block ^= bool(apdu)
    assert flipper.nfc_tx[:1] == b"\xf2"


def test_nfc_cannot_destroy():
    """Without a PIN, someone merely nearby cannot overwrite keys, set a PIN or rewrite largeBlob."""
    flipper = Flipper({})
    usb = connect_usb(flipper)
    credential = register(usb, rk=True)
    LargeBlobs(usb).put_blob(b"k" * 32, b"mine")
    flipper.button = None
    device = NfcDevice(flipper)
    nfc = Ctap2(device)
    raises(CtapError.ERR.CREDENTIAL_EXCLUDED, register, nfc, rk=True)
    register(nfc, {**USER, "id": b"user-2"}, rk=True)
    raises(CtapError.ERR.NOT_ALLOWED, LargeBlobs(nfc).write_blob_array, [])
    with patch.object(ClientPin, "is_supported", staticmethod(lambda info: True)):
        raises(CtapError.ERR.NOT_ALLOWED, ClientPin(nfc).set_pin, "1234")
    flipper.button = KEY_OK
    login(usb, credential)
    assert not usb.get_info().options["clientPin"] and LargeBlobs(usb).get_blob(b"k" * 32) == b"mine"

    # All of it is possible once the PIN verifies the user
    ClientPin(usb).set_pin("1234")
    pin = ClientPin(Ctap2(device), PinProtocolV2())
    token = pin.get_pin_token("1234", ClientPin.PERMISSION.MAKE_CREDENTIAL, RP["id"])
    new = register(nfc, rk=True, pin_uv_param=pin.protocol.authenticate(token, HASH), pin_uv_protocol=2)
    raises(CtapError.ERR.NO_CREDENTIALS, login, usb, credential)
    login(usb, new)
    token = pin.get_pin_token("1234", ClientPin.PERMISSION.LARGE_BLOB_WRITE)
    LargeBlobs(nfc, pin.protocol, token).write_blob_array([])
    assert LargeBlobs(usb).get_blob(b"k" * 32) is None


def test_nfc_between_usb_packets():
    """An NFC request that arrives in the middle of a USB request does not corrupt the USB request."""
    flipper = Flipper({})
    device, usb = NfcDevice(flipper), connect_usb(flipper)
    credential = register(usb)
    request = b"\2" + cbor.encode({1: RP["id"], 2: HASH, 3: allow(credential)})
    channel = usb.device._channel_id.to_bytes(4)
    packets = [channel + b"\x90" + len(request).to_bytes(2) + request[:57]]
    packets += [channel + bytes([i]) + request[57 + 59 * i :][:59] for i in range((len(request) - 57 + 58) // 59)]
    flipper.outbox.clear()
    usb.device._connection.write_packet(packets[0])
    before = flipper.vibrations
    nfc_post(flipper, device, request)
    flipper.run()
    assert flipper.vibrations == before  # not processed yet
    for packet in packets[1:]:
        usb.device._connection.write_packet(packet)
    answer = next(p for p in flipper.outbox if p[4] == 0x90)
    assert answer[7] == 0, answer.hex()
    assert device.frame(b"\xf2\4")[1] == 0  # the waiting NFC request is answered too
    device.block ^= 1
    # A USB request that never completes does not block NFC forever
    usb.device._connection.write_packet(packets[0])
    assert device.apdu(b"\x80\x10\0\0\1\4\0")[1] == 0x9000


def test_nfc_left_in_queue():
    """An NFC peer sends a request and leaves while USB waits for approval."""
    flipper = Flipper({})
    device, usb = NfcDevice(flipper), connect_usb(flipper)
    credential = register(usb)
    request = b"\2" + cbor.encode({1: RP["id"], 2: HASH, 3: allow(credential)})

    def come_and_go(_):
        flipper.button = KEY_OK
        nfc_post(flipper, device, request)
        leaves(flipper)

    before, flipper.button = flipper.vibrations, come_and_go
    login(usb, credential)
    assert flipper.vibrations == before + 1  # only for USB

    # The peer leaves while an erase waits for approval, and the next peer also sends a request and leaves
    waits = []

    def two_leave(_):
        flipper.button = lambda _: waits.append(1) or flipper.press(KEY_OK)
        leaves(flipper)
        device.block = 0
        flipper.nfc_event(NFC_ACTIVATED)
        for data in (b"\xe0\x80", b"\x02" + bytes.fromhex("00a4040008a0000006472f000100")):
            flipper.nfc_event(NFC_RX_END, data + crc_a(data))
        device.block = 1
        nfc_post(flipper, device, b"\4")
        leaves(flipper)

    device.select()
    flipper.button = two_leave
    nfc_post(flipper, device, b"\7")
    flipper.run()
    assert not waits and flipper.redraw()[0] in IDLE
    flipper.button = KEY_OK
    login(usb, credential)

    # A Back pressed during processing only closes the result
    device.select()
    nfc_post(flipper, device, request)
    flipper.while_working = lambda _: flipper.press(KEY_BACK)
    flipper.run()
    assert flipper.exit_code is None and flipper.redraw()[0] in IDLE
    assert flipper.quit() == 0 and flipper.live == 0


def test_nfc_changes_hands():
    """A peer that selects the app again cannot take over a command in progress, even if the field stayed on."""
    flipper = Flipper({})
    device = NfcDevice(flipper)
    nfc = Ctap2(device)
    register(nfc, rk=True)
    register(nfc, {**USER, "id": b"user-2"}, rk=True)
    for end in ("80120100", ""):
        assert nfc.get_assertion(RP["id"], HASH).number_of_credentials == 2
        if end:
            assert device.apdu(bytes.fromhex(end)) == (b"", 0x9000)
        assert device.apdu(bytes.fromhex("00a4040008a0000006472f000100")) == (b"FIDO_2_0", 0x9000)
        raises(CtapError.ERR.NOT_ALLOWED, nfc.get_next_assertion)

    # A USB client claiming an NFC channel number cannot cancel an erase waiting for approval
    def spoof(_):
        flipper.button = KEY_OK
        flipper.inbox.extend((b"\xfe" + n.to_bytes(3) + bytes([CTAPHID_CANCEL, 0, 0])).ljust(64, b"\0") for n in range(9))

    flipper = Flipper({})
    nfc = Ctap2(NfcDevice(flipper))
    flipper.button = spoof
    nfc.reset()


def test_nfc_early_interrupt():
    """An interrupt from before the NFC thread starts goes to the main thread, and NFC would then stop responding."""
    original, opened = Flipper.nfc_start, []

    def start(self, *args):
        original(self, *args)
        opened.append(1)
        if len(opened) == 1:
            self.flags |= 1 << 1

    def config(self, *args):
        self.flags = 0  # furi_hal_nfc_event_start
        original_config(self, *args)

    original_config = Flipper.nfc_config
    with patch.object(Flipper, "nfc_start", start), patch.object(Flipper, "nfc_config", config):
        flipper = Flipper({})
    assert len(opened) == 2
    register(Ctap2(NfcDevice(flipper)))
    assert flipper.quit() == 0 and flipper.live == 0


def test_nfc_lost_frames():
    """The reader misses a response and asks for it again."""
    flipper = Flipper({})
    device = NfcDevice(flipper)
    data = bytes([0x02 | device.block]) + b"\x80\x10\0\0\1\4\0"
    reply = device.frame(data)
    while reply[0] == 0xF2:
        reply = device.frame(reply)
    whole = b""
    while True:
        again = device.frame(bytes([0xB2 | reply[0] & 1]))  # R(NAK), with the number of the block that was missed
        assert again == reply
        whole += reply[1:]
        if not reply[0] & 0x10:
            break
        reply = device.frame(bytes([0xA2 | ~reply[0] & 1]))
    assert whole[:1] == b"\0" and whole[-2:] == b"\x90\0"
    # Broken frames get no answer
    flipper.nfc_tx = None
    assert flipper.nfc_event(NFC_RX_END, b"\x02\0\xa4\4\0??") == NFC_CONTINUE and flipper.nfc_tx is None


def test_nfc_cancel():
    """NFCCTAP_GETRESPONSE with P1=0x11, while waiting for approval and while queued behind USB."""
    flipper = Flipper({})
    device = NfcDevice(flipper, polling=True)
    usb = connect(flipper)

    def message(request):
        return bytes([0x80, 0x10, 0x80, 0, 0]) + len(request).to_bytes(2) + request + b"\0\0"

    def send(data):
        """The reader makes one exchange while a request is processed."""
        flipper.nfc_tx = None
        data = bytes([0x02 | device.block]) + data
        flipper.nfc_event(NFC_RX_END, data + crc_a(data))
        device.block ^= 1
        return flipper.nfc_tx[1:-2]

    def cancels(_):
        flipper.button = None
        device.block ^= 1  # the response to the request itself has already arrived
        assert send(bytes.fromhex("80111100000000")) == b"\2\x91\0"

    flipper.button = cancels
    assert device.apdu(message(b"\7")) == (b"\1", 0x9100)
    device.block ^= 1  # for the one exchange in between
    assert device.apdu(bytes.fromhex("80110000000000")) == (b"\x2d", 0x9000)
    assert flipper.redraw()[0] in IDLE

    flipper.button = KEY_OK
    credential = register(usb)
    request = message(b"\2" + cbor.encode({1: RP["id"], 2: HASH, 3: allow(credential)}))

    def queued(_):
        # The screen shows the USB approval, so the phone must not say "touch your key"
        assert flipper.redraw()[0] == "Sign in?"
        assert send(request) == send(bytes.fromhex("80111100000000")) == b"\1\x91\0"
        flipper.button = KEY_OK

    flipper.button = queued
    login(usb, credential)
    assert device.apdu(bytes.fromhex("80110000000000")) == (b"\x2d", 0x9000)
    assert flipper.asked[-1] == "Sign in? via USB"
    login(Ctap2(device), credential)


def test_nfc_odd_readers():
    """Quirks of readers, and things that must be rejected."""
    flipper = Flipper({})
    device = NfcDevice(flipper)

    def frame(data, command=NFC_CONTINUE):
        flipper.nfc_tx = None
        assert flipper.nfc_event(NFC_RX_END, data + crc_a(data)) == command
        return flipper.nfc_tx and flipper.nfc_tx[:-2]

    get_info = b"\x80\x10\0\0\1\4\0"
    select = bytes.fromhex("00a4040008a0000006472f0001")
    assert device.apdu(select) == (b"FIDO_2_0", 0x9000)  # no Le
    assert device.apdu(bytes.fromhex("00a4040007a0000000041010")) == (b"", 0x6A82)
    assert device.apdu(get_info) == (b"", 0x6985)
    assert device.apdu(select)[1] == 0x9000
    assert device.apdu(bytes.fromhex("80120100")) == (b"", 0x9000)  # CONTROL END
    assert device.apdu(get_info) == (b"", 0x6985)
    assert device.apdu(select)[1] == 0x9000
    assert device.apdu(b"\x80\x99\0\0")[1] == 0x6D00
    assert device.apdu(b"") == (b"", 0x6700)  # an empty I-block checks whether we are still there
    # An R(NAK) with another number also checks whether we are still there
    assert frame(bytes([0xB2 | device.block])) == bytes([0xA2 | device.block ^ 1])
    # If the previous frame is delivered again, repeat the same answer without moving on
    again = frame(bytes([0x02 | device.block]) + select)
    assert frame(bytes([0x02 | device.block]) + select) == again
    device.block ^= 1
    assert device.apdu(select)[1] == 0x9000
    # Only answers a PPS that keeps the speed
    assert frame(b"\xd0\x11\0") == b"\xd0" and frame(b"\xd0\x11\5") is None
    # A reader that can only receive 32 bytes at a time
    assert frame(b"\xc2", NFC_SLEEP) == b"\xc2"
    flipper.nfc_event(NFC_ACTIVATED)
    assert frame(b"\xe0\x20")[1:2] == b"\x78"
    device.block = 0
    with patch.object(device, "frame", wraps=device.frame) as frames:
        frames.side_effect = lambda data: replies.append(NfcDevice.frame(device, data)) or replies[-1]
        replies = []
        assert device.apdu(select)[1] == 0x9000
        assert Ctap2(device).info.max_msg_size == 2048
    assert max(map(len, replies)) + 2 == 32
    # HLTA after selection and before RATS
    flipper.nfc_event(NFC_ACTIVATED)
    assert frame(b"\x50\0", NFC_SLEEP) is None


def test_nfc_heaviest():
    for options in ({}, {"polling": True, "short": True}):
        with patch.dict(globals(), connect=lambda flipper: Ctap2(NfcDevice(flipper, **options))):
            test_garbage_does_not_crash()
            test_full_storage()


def passkeys(ctap, *names):
    """Newer keys are higher in the list."""
    for i, (site, name) in enumerate(names):
        user = {"id": b"id-%d" % i, "name": name, "displayName": "Display"}
        ctap.make_credential(HASH, {"id": site, "name": site}, user, PARAMS, options={"rk": True})
    ctap.device._connection.flipper.is_ready()


def users(ctap, pin="1234"):
    """The list of keys as seen from the PC."""
    client = ClientPin(ctap, PinProtocolV2())
    if not ctap.get_info().options["clientPin"]:
        client.set_pin(pin)
    manager = CredentialManagement(ctap, client.protocol, client.get_pin_token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT))
    R = CredentialManagement.RESULT
    found = {}
    if manager.get_metadata()[R.EXISTING_CRED_COUNT]:
        for rp in manager.enumerate_rps():
            for cred in manager.enumerate_creds(rp[R.RP_ID_HASH]):
                found[rp[R.RP]["id"], cred[R.USER]["id"]] = cred[R.USER]
    return found


def test_passkey_list():
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    assert flipper.redraw() == ["Ready: USB / NFC", "Keys 0", "Settings"]
    assert flipper.tap(KEY_OK) == ["No keys yet", "Register on a site"]
    assert flipper.tap(KEY_OK, KEY_DOWN, KEY_UP, KEY_BACK)[1] == "Keys 0"
    names = [("a.example", "ann"), ("b.example", "ben@example.com"), ("c.example", "\u5c71\u7530"), ("d.example", "dan"), ("e.example", "eve")]
    passkeys(ctap, *names)
    assert flipper.redraw()[1] == "Keys 5"
    # Newest first, 3 at a time. Wraps around at the ends
    assert flipper.tap(KEY_LEFT) == ["e.example", "eve", "d.example", "dan", "c.example", "(can't show name)"]
    assert flipper.tap(KEY_DOWN, KEY_DOWN)[:2] == ["d.example", "dan"]
    assert flipper.tap(KEY_DOWN, KEY_DOWN)[-2:] == ["a.example", "ann"]
    assert flipper.tap(KEY_DOWN)[:2] == ["e.example", "eve"]
    assert flipper.tap(KEY_UP, KEY_UP, KEY_OK) == ["b.example", "ben@example.com", "Key 4 of 5", "Delete", "Rename"]
    # Only a long press of OK deletes. An OK held since before the confirmation appeared does not
    asked = ["Delete key?", "Cancel", "Hold", "ben@example.com", "b.example"]
    assert flipper.tap(KEY_LEFT) == asked and flipper.tap(KEY_OK) == asked and flipper.tap(KEY_RIGHT, KEY_UP) == asked
    assert flipper.tap(KEY_LEFT)[2] == "Key 4 of 5"
    flipper.press(KEY_OK, [TYPE_PRESS])
    assert flipper.tap(KEY_LEFT) == asked and flipper.tap(KEY_OK, kinds=[TYPE_LONG]) == asked
    flipper.press(KEY_OK, HOLD, remote=True)
    flipper.run()
    assert flipper.redraw() == asked
    assert flipper.tap(KEY_OK, kinds=HOLD) == ["b.example", "Deleted"]
    # A key press closes the result
    assert flipper.tap(KEY_OK)[:2] == ["d.example", "dan"] and flipper.tap(KEY_OK)[2] == "Key 4 of 4"
    assert {name for name, _ in users(ctap)} == {"a.example", "c.example", "d.example", "e.example"}
    # Only the name changes
    assert flipper.tap(KEY_BACK, KEY_UP, KEY_OK)[:2] == ["c.example", "(can't show name)"]
    assert flipper.tap(KEY_RIGHT) == ["Name for this key", ""]
    assert flipper.type("  ")[1] == "(can't show name)"
    flipper.tap(KEY_RIGHT)
    assert flipper.type("taro work") == ["c.example", "Name saved"]
    assert flipper.is_ready() is False and flipper.redraw()[:2] == ["c.example", "taro work"]
    assert flipper.tap(KEY_RIGHT) == ["Name for this key", "taro work"]
    assert flipper.tap(KEY_BACK)[1] == "taro work"
    assert users(ctap)["c.example", b"id-2"] == {"id": b"id-2", "name": "taro work", "displayName": "Display"}
    assert flipper.quit() == 0 and flipper.live == 0, flipper.live
    # Changes survive a restart, and a deleted key cannot sign in
    ctap = connect(Flipper(files))
    ctap.get_assertion("c.example", HASH)
    raises(CtapError.ERR.NO_CREDENTIALS, ctap.get_assertion, "b.example", HASH)


def test_split_keys():
    """SSH keys appear in the list, stop working when deleted, and need the key file on the PC (the credential ID)."""
    missing = CtapError.ERR.NO_CREDENTIALS
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    passkeys(ctap, ("a.example", "ann"))
    register(ctap)  # a site key that is not stored on the device stays out of the list, as before
    first, second = ssh_register(ctap), ssh_register(ctap)
    assert flipper.is_ready() and flipper.redraw()[1] == "Keys 3"
    assert flipper.tap(KEY_LEFT) == ["ssh:", "openssh", "ssh:", "openssh", "a.example", "ann"]
    assert flipper.tap(KEY_OK) == ["ssh:", "openssh", "1/3  Needs PC file", "Delete", "Rename"]
    flipper.tap(KEY_BACK, KEY_BACK)

    # The same user ID does not replace a key. Nor do these and -O resident keys replace each other
    zero = {"id": bytes(32), "name": "openssh", "displayName": "openssh"}
    raises(missing, ctap.get_assertion, "ssh:", HASH, options={"up": False})
    for _ in range(2):
        resident = ctap.make_credential(HASH, {"id": "ssh:"}, zero, PARAMS, options={"rk": True})
    third = ssh_register(ctap, "ssh:third")
    assert ctap.get_assertion("ssh:", HASH).credential["id"] == resident.auth_data.credential_data.credential_id
    raises(missing, ctap.get_assertion, "ssh:third", HASH)
    ctap = connect(Flipper(files))
    for credential in (first, second):
        ssh_login(ctap, credential)
        ssh_login(ctap, credential, options={"up": False})  # ssh uses this to check for the key before signing
        raises(CtapError.ERR.CREDENTIAL_EXCLUDED, ssh_register, ctap, exclude_list=allow(credential))
    ssh_login(ctap, third, "ssh:third")
    # SSH keys made by earlier versions (that form is now made only with credBlob) still work and are not stored
    old = ssh_register(ctap, extensions={"credBlob": b"x"})
    assert len(old.credential_id) == 241 and ssh_login(ctap, old)

    # The stored hash, a one-bit change and another RP ID do not work
    tag = hashlib.sha256(b"iruka split credential" + first.credential_id).digest()
    assert any(tag in value for value in stored_values(files).values())
    broken = bytes([first.credential_id[0] ^ 1]) + first.credential_id[1:]
    for site, key in ("ssh:", tag), ("ssh:", broken), ("ssh:third", first.credential_id), ("example.com", first.credential_id):
        raises(missing, ctap.get_assertion, site, HASH, [{"type": "public-key", "id": key}])

    # The PC cannot see, delete or change them, but they count toward the space used
    assert set(users(ctap)) == {("a.example", b"id-0"), ("ssh:", bytes(32))}
    client = ClientPin(ctap, PinProtocolV2())
    token = client.get_pin_token("1234", ClientPin.PERMISSION.CREDENTIAL_MGMT)
    manager = CredentialManagement(ctap, client.protocol, token)
    R = CredentialManagement.RESULT
    metadata = manager.get_metadata()
    assert (metadata[R.EXISTING_CRED_COUNT], metadata[R.MAX_REMAINING_COUNT]) == (2, 64 - 5)
    assert len(manager.enumerate_creds(hashlib.sha256(b"ssh:").digest())) == 1
    assert manager.enumerate_creds(hashlib.sha256(b"ssh:third").digest()) == []
    for key in tag, first.credential_id:
        raises(missing, manager.delete_cred, {"type": "public-key", "id": key})
        raises(missing, manager.update_user_info, {"type": "public-key", "id": key}, {**zero, "name": "x"})

    # Still works after renaming. Deleting stops only that key
    flipper = ctap.device._connection.flipper
    assert flipper.is_ready()
    assert flipper.tap(KEY_LEFT, KEY_OK)[0] == "ssh:third"
    flipper.tap(KEY_RIGHT)
    assert flipper.type("server") == ["ssh:third", "Name saved"]
    assert flipper.tap(KEY_OK)[:3] == ["ssh:third", "server", "1/5  Needs PC file"]
    ssh_login(ctap, third, "ssh:third")
    flipper.is_ready()
    flipper.tap(KEY_OK)
    assert flipper.tap(KEY_LEFT)[0] == "Delete key?" and flipper.tap(KEY_OK, kinds=HOLD) == ["ssh:third", "Deleted"]
    for ctap in ctap, connect(Flipper(files)):
        raises(missing, ssh_login, ctap, third, "ssh:third")
        ssh_login(ctap, first)
        ssh_login(ctap, second)


def test_split_key_pin():
    """A key made with -O verify-required does not work without a PIN."""
    ctap = connect(Flipper({}))
    client = ClientPin(ctap, PinProtocolV2())
    client.set_pin("1234")

    def auth(permission):
        token = client.get_pin_token("1234", permission, "ssh:")
        return {"pin_uv_param": client.protocol.authenticate(token, HASH), "pin_uv_protocol": 2}

    credential = ssh_register(ctap, extensions={"credProtect": 3}, **auth(ClientPin.PERMISSION.MAKE_CREDENTIAL))
    raises(CtapError.ERR.NO_CREDENTIALS, ssh_login, ctap, credential)
    assert ssh_login(ctap, credential, **auth(ClientPin.PERMISSION.GET_ASSERTION)).auth_data.is_user_verified()


def test_split_keys_not_over_nfc():
    """Someone merely nearby can neither fill the slots nor sign, even with the key file from the PC, with or without a PIN."""
    files = {}
    flipper = Flipper(files)
    usb, nfc = connect_usb(flipper), Ctap2(NfcDevice(flipper))
    credential = ssh_register(usb)
    for _ in range(2):
        raises(CtapError.ERR.OPERATION_DENIED, ssh_register, nfc)
        raises(CtapError.ERR.NO_CREDENTIALS, ssh_login, nfc, credential)
        assert sum(b"ssh:" in value for value in stored_values(files).values()) == 1
        ssh_login(usb, credential)
        if not usb.get_info().options["clientPin"]:
            ClientPin(usb).set_pin("1234")


def split_plaintext(files, credential):
    """Decrypts the contents, including the private key, from the PC key file and the SD card,
    with an implementation separate from the app's."""
    extracted = hmac.digest(bytes(32), credential.credential_id, "sha256")
    encryption, authentication = (
        hmac.digest(extracted, info + b"\1", "sha256") for info in (b"iruka split encryption", b"iruka split authentication")
    )
    tag = hashlib.sha256(b"iruka split credential" + credential.credential_id).digest()
    (record,) = (value for value in stored_values(files).values() if tag in value)
    wrapped = cbor.decode(record)[12]
    assert hmac.digest(authentication, wrapped[:-32], "sha256") == wrapped[-32:]
    return Cipher(algorithms.AES(encryption), modes.CBC(wrapped[1:17])).decryptor().update(wrapped[17:-32])


def test_split_key_needs_both():
    """Copying the Flipper and the SD card gives neither the private key nor the credential ID without the PC key file."""
    files = {}
    credential = ssh_register(connect(Flipper(files)))
    secret = private_key(split_plaintext(files, credential), credential)
    values = b"".join(stored_values(files).values())
    for number in (secret.to_bytes(32), secret.to_bytes(32, "little"), credential.credential_id):
        assert number not in values


def test_split_key_storage_failures():
    """A key rejected because writing failed does not remain. Existing keys still work after a power cut partway."""
    original = {}
    credential = ssh_register(connect(Flipper(original)))
    late = 0
    for fail_at in range(startup_calls(original), 1000):
        files = dict(original)
        flipper = Flipper(files, fail_at=(fail_at,))
        try:
            ssh_register(connect(flipper))
        except CtapError:
            late += f"{DIRECTORY}/06a5" in files  # a failed read after saving (test_failed_write_does_not_take_effect)
        ssh_login(connect(Flipper(files)), credential)
        if flipper.storage_calls <= fail_at:
            break
    assert late <= 2, late
    for after in range(100):
        files = dict(original)
        done = interrupted(files, ssh_register, power_loss_after=after)
        ssh_login(connect(Flipper(files)), credential)
        if done:
            break
    assert after >= 6, after


def test_split_keys_full():
    """Rejects at 64 keys, without falling back to the old form that is not listed."""
    ctap = connect(Flipper({}))
    keys = [ssh_register(ctap) for _ in range(64)]
    raises(CtapError.ERR.KEY_STORE_FULL, ssh_register, ctap)
    ids = [{"type": "public-key", "id": os.urandom(32)} for _ in range(4)] + allow(keys[0])
    ctap.get_assertion("ssh:", HASH, ids).verify(HASH, keys[0].public_key)


def test_requests_while_browsing():
    """Answers requests while a list or the keyboard is open, then returns to the same screen."""
    flipper = Flipper({})
    ctap = connect(flipper)
    passkeys(ctap, ("a.example", "ann"), ("b.example", "ben"))
    flipper.tap(KEY_OK, KEY_DOWN, KEY_OK)
    detail = flipper.redraw()
    assert detail[:3] == ["a.example", "ann", "Key 2 of 2"]
    # An OK right after the approval screen appears is not accepted
    def early(f):
        f.press(KEY_OK)
        f.button = None

    flipper.button, flipper.guard = early, 0
    raises(CtapError.ERR.USER_ACTION_TIMEOUT, ctap.get_assertion, "a.example", HASH)
    flipper.guard = 500
    flipper.is_ready()
    flipper.button = KEY_LEFT
    raises(CtapError.ERR.OPERATION_DENIED, ctap.get_assertion, "a.example", HASH)
    assert flipper.redraw() == ["Denied"] and flipper.tap(KEY_OK) == detail
    # While typing
    flipper.button = KEY_OK
    flipper.tap(KEY_RIGHT)
    flipper.uc.mem_write(flipper.keyboard["buffer"], b"annie\0")
    ctap.get_assertion("a.example", HASH)
    assert flipper.redraw() == ["a.example", "Signed in"]
    flipper.is_ready()
    assert flipper.redraw() == ["Name for this key", "annie"]
    # The open key stays the same when other keys are added
    passkeys(ctap, ("c.example", "cat"))
    assert flipper.redraw() == ["Name for this key", "annie"]
    assert flipper.tap(KEY_BACK)[:3] == ["a.example", "ann", "Key 3 of 3"]
    # If the open key is replaced, return to the list. Even during a delete confirmation, no other key is deleted
    flipper.tap(KEY_LEFT)
    user = {"id": b"id-0", "name": "new"}
    ctap.make_credential(HASH, {"id": "a.example", "name": ""}, user, PARAMS, options={"rk": True})
    assert not flipper.is_ready() and flipper.redraw()[4:] == ["b.example", "ben"], flipper.redraw()
    flipper.tap(KEY_OK, kinds=HOLD)
    assert flipper.quit() == 0 and flipper.live == 0
    # NFC results are shown too, without delaying the next request
    flipper = Flipper({})
    nfc = Ctap2(NfcDevice(flipper))
    credential = register(nfc)
    for _ in range(3):
        login(nfc, credential)
    assert flipper.asked == [] and flipper.vibrations == 4


def test_site_names():
    """Does not make a fake site look real. Long names keep their end, and characters that cannot be shown become ?."""
    flipper = Flipper({})
    ctap = connect(flipper)
    long = "accounts.google.com." + "x" * 200 + ".evil.example"
    shown = {long: long, "gооgle.com": "g????gle.com", "a\0b.example": "a?b.example"}
    for site, expected in shown.items():
        seen = []
        flipper.button = lambda f: (seen.extend(f.redraw()), f.press(KEY_BACK))
        raises(
            CtapError.ERR.OPERATION_DENIED, ctap.make_credential, HASH, {"id": site, "name": "Bank"}, USER, PARAMS
        )
        name = next(text for text in seen if text not in ("Register?", "via USB", "Deny", "OK"))
        assert name == expected or expected.endswith(name.removeprefix("...")) and name.startswith("..."), name
        # Up to the width of the screen
        assert 5 * len(name) <= 124, name
    # A request without a name does not show the name of the previous site
    flipper.button = lambda f: (seen.clear(), seen.extend(f.redraw()), f.press(KEY_OK))
    ctap.selection()
    assert seen[0] == "Use this key?" and "" in seen, seen
    assert flipper.redraw()[0] in IDLE


def test_pin_on_device():
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    settings = ["NFC", "On", "<", "PIN", "Set", "PIN lock", "Off", ">", "Erase all keys", ""]
    assert flipper.tap(KEY_RIGHT) == settings
    # Turning PIN lock on first starts by setting a PIN
    assert flipper.tap(KEY_DOWN, KEY_DOWN, KEY_LEFT) == settings
    assert flipper.tap(KEY_RIGHT) == ["New PIN (4 or more)", ""]
    assert flipper.type("123") == ["Use 4 or more", "Too short"]
    assert flipper.tap(KEY_OK) == ["New PIN (4 or more)", ""]
    assert flipper.type("1234") == ["New PIN again", ""]
    assert flipper.type("1235") == ["Start over", "PINs differ"]
    flipper.tap(KEY_OK)
    flipper.type("1234")
    assert flipper.type("1234") == ["PIN saved"]
    assert flipper.tap(KEY_OK)[4:8] == ["Change", "PIN lock", "On", "<"]
    # The PC can use the same PIN, and the PIN does not stay in the device's memory
    assert len(ClientPin(ctap, PinProtocolV2()).get_pin_token("1234")) == 32
    memory = bytes(flipper.uc.mem_read(HEAP, HEAP_SIZE) + flipper.uc.mem_read(STACK, flipper.stack_size))
    assert b"1234\0\0\0\0" not in memory and b"1235\0\0\0\0" not in memory
    # The PIN opens the list and settings. Wrong attempts are counted together with those from the PC
    flipper.tap(KEY_BACK)
    assert flipper.tap(KEY_OK) == ["Enter PIN", ""] and flipper.tap(KEY_BACK)[0] in IDLE
    flipper.tap(KEY_RIGHT)
    assert flipper.type("9999") == ["7 tries left", "Wrong PIN"]
    raises(CtapError.ERR.PIN_INVALID, ClientPin(ctap, PinProtocolV2()).get_pin_token, "9999")
    assert flipper.tap(KEY_OK) == ["Enter PIN", ""]
    assert flipper.type("1234") == settings[:4] + ["Change", "PIN lock", "On", "<"] + settings[8:]
    assert ClientPin(ctap).get_pin_retries()[0] == 8
    # Changing it requires the current PIN
    token = ClientPin(ctap, PinProtocolV2()).get_pin_token("1234", ClientPin.PERMISSION.CREDENTIAL_MGMT)
    assert flipper.tap(KEY_DOWN, KEY_OK) == ["Current PIN", ""]
    assert flipper.type("1234") == ["New PIN (4 or more)", ""]
    flipper.type("pass word_9")
    assert flipper.type("pass word_9") == ["PIN saved"]
    raises(CtapError.ERR.PIN_AUTH_INVALID, CredentialManagement(ctap, PinProtocolV2(), token).get_metadata)
    ClientPin(ctap, PinProtocolV2()).get_pin_token("pass word_9")
    assert flipper.quit() == 0 and flipper.live == 0, flipper.live
    # After 3 wrong attempts in a row, no more until the app is reopened. 8 in total is the end
    for opened in range(3):
        flipper = Flipper(files)
        assert flipper.redraw()[0] in IDLE
        flipper.tap(KEY_RIGHT)
        for attempt in range(3):
            left = 7 - opened * 3 - attempt
            shown = flipper.type("0000")
            if left == 0:
                assert shown == ["Erase to use a PIN again", "PIN blocked"]
                break
            if attempt == 2:
                assert shown == ["Reopen the app", "PIN blocked"]
                raises(CtapError.ERR.PIN_AUTH_BLOCKED, ClientPin(connect(flipper)).get_pin_token, "pass word_9")
                assert flipper.is_ready() and flipper.tap(KEY_LEFT)[1] == "PIN blocked"
            else:
                assert shown == [f"{left} {'try' if left == 1 else 'tries'} left", "Wrong PIN"], shown
                flipper.tap(KEY_OK)
        assert flipper.quit() == 0 and flipper.live == 0
    flipper = Flipper(files)
    assert flipper.tap(KEY_RIGHT) == ["Erase to use a PIN again", "PIN blocked"]
    # Erasing everything from the PC also removes the PIN and PIN lock
    connect(flipper).reset()
    assert flipper.redraw() == ["All erased"] and flipper.is_ready() and not files
    assert flipper.tap(KEY_RIGHT) == settings


def test_pin_race():
    """If a PIN is set from the PC while typing, it cannot be changed without knowing it."""
    flipper = Flipper({})
    ctap = connect(flipper)
    flipper.tap(KEY_RIGHT, KEY_DOWN, KEY_OK)
    flipper.type("5678")
    ClientPin(ctap, PinProtocolV2()).set_pin("1234")
    assert flipper.type("5678") == ["Current PIN", ""]
    ClientPin(ctap, PinProtocolV2()).get_pin_token("1234")


def test_erase_on_device():
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    passkeys(ctap, ("a.example", "ann"))
    LargeBlobs(ctap).put_blob(b"k" * 32, b"mine")
    old = register(ctap)
    ClientPin(ctap, PinProtocolV2()).set_pin("1234")
    flipper.now += 60_000  # the PC can only erase everything within 10 seconds of startup
    flipper.is_ready()
    asked = ["Erase ALL?", "Cancel", "Hold", "Keys and PIN", "Every site will stop working"]
    assert flipper.tap(KEY_RIGHT, KEY_DOWN, KEY_DOWN, KEY_DOWN, KEY_OK) == asked
    assert flipper.tap(KEY_OK) == asked and files
    # Holding the OK that selected it does not erase
    flipper.tap(KEY_BACK)
    assert flipper.tap(KEY_OK, kinds=HOLD) == asked and files
    assert flipper.tap(KEY_OK, kinds=HOLD) == ["All erased"] and not files, sorted(files)
    assert flipper.tap(KEY_OK, KEY_DOWN)[:2] == ["PIN lock", "Off"] and "0 / 64" in flipper.redraw()
    raises(CtapError.ERR.NO_CREDENTIALS, login, ctap, old)
    assert ctap.get_info().options["clientPin"] is False
    assert flipper.quit() == 0 and flipper.live == 0


def test_nfc_switch():
    files = {}
    flipper = Flipper(files)
    credential = register(connect(flipper))
    flipper.is_ready()
    assert flipper.tap(KEY_RIGHT, KEY_OK)[:3] == ["NFC", "Off", ">"] and flipper.nfc is None and not flipper.buffers
    assert flipper.tap(KEY_LEFT)[1] == "Off" and flipper.tap(KEY_BACK)[0] == "Ready: USB"
    flipper.plug(False)
    flipper.run()
    assert flipper.redraw()[0] == "Connect USB"
    assert flipper.quit() == 0 and flipper.live == 0
    # Stays off after a restart, and after erasing everything
    flipper = Flipper(files)
    assert flipper.nfc is None and flipper.redraw()[0] == "Ready: USB"
    connect(flipper).reset()
    flipper = Flipper(files)
    assert flipper.nfc is None and len(files) == 2
    assert flipper.tap(KEY_RIGHT, KEY_RIGHT)[1] == "On" and flipper.nfc and not files
    Ctap2(NfcDevice(flipper))
    raises(CtapError.ERR.NO_CREDENTIALS, login, connect(flipper), credential)


def test_menu_card_errors():
    """If the SD card stops working partway, the app does not hang and never claims to have deleted or changed anything."""
    files = {}
    ctap = connect(flipper := Flipper(files))
    passkeys(ctap, ("a.example", "ann"), ("b.example", "ben"))
    flipper.quit()
    paths = {
        "list": [(KEY_OK, SHORT)],
        "delete": [(KEY_OK, SHORT), (KEY_OK, SHORT), (KEY_LEFT, SHORT), (KEY_OK, HOLD)],
        "nfc": [(KEY_RIGHT, SHORT), (KEY_OK, SHORT)],
        "erase": [(KEY_RIGHT, SHORT), (KEY_UP, SHORT), (KEY_UP, SHORT), (KEY_UP, SHORT), (KEY_OK, SHORT), (KEY_OK, HOLD)],
    }
    good = {"delete": "Deleted", "erase": "All erased"}
    for name, steps in paths.items():
        begin = startup_calls(files)
        flipper = Flipper(dict(files))
        for key, kinds in steps:
            flipper.tap(key, kinds=kinds)
        for fail_at in {*range(begin, flipper.storage_calls)} if name != "erase" else range(begin, begin + 20):
            card = dict(files)
            flipper = Flipper(card, fail_at=(fail_at,))
            shown = []
            for key, kinds in steps:
                shown = flipper.tap(key, kinds=kinds)
                if "Storage error" in shown:
                    break
            if name in good and good[name] in shown:
                assert len(card) < len(files), (name, fail_at)
            elif "Storage error" not in shown:
                assert name not in good, (name, fail_at, shown)
            flipper.is_ready()
            assert flipper.quit() == 0 and flipper.live == 0, (name, fail_at)


def swap_words(data):
    return b"".join(data[i : i + 4][::-1] for i in range(0, len(data), 4))


def stored_values(files):
    """Decrypts the SD card with an implementation separate from the app's. A dict from key number to value."""
    label = swap_words(b"iruka passkey device secret v1\0\0")
    secret = swap_words(Cipher(algorithms.AES(b"D" * 32), modes.CBC(bytes(16))).encryptor().update(label))
    extracted = hmac.digest(bytes(32), secret, "sha256")
    encryption, authentication = (
        hmac.digest(extracted, info + b"\1", "sha256") for info in (b"encryption", b"authentication")
    )
    values = {}
    for path, sealed in files.items():
        key = bytes.fromhex(path.rsplit("/", 1)[1][:4])
        assert hmac.digest(authentication, key + sealed[:-32], "sha256") == sealed[-32:]
        plain = Cipher(algorithms.AES(encryption), modes.CBC(sealed[:16])).decryptor().update(sealed[16:-32])
        assert plain.endswith(plain[-1:] * plain[-1]) and 1 <= plain[-1] <= 16
        values[int.from_bytes(key)] = plain[: -plain[-1]]
    return values


def test_storage_format():
    """If the format or the key derivation changed, everyone who updates would lose all their keys."""
    files = {}
    ctap = connect(Flipper(files))
    register(ctap, rk=True)
    login(ctap, register(ctap))
    values = stored_values(files)
    assert struct.unpack("<I", values[0x7FF])[0] > 1  # the signature counter
    assert any(RP["id"].encode() in value for value in values.values())
    assert len({sealed[:16] for sealed in files.values()}) >= len(files) // 2  # the IV changes on every write


def test_hmac_secret():
    """Every sign-in gives the same secret value. It does not change with the PIN protocol or a restart."""
    files = {}
    ctap = connect(Flipper(files))
    credential = register(ctap, extensions={"hmac-secret": True})
    salts = [b"\x01" * 32, b"\x02" * 32]

    def derive(ctap, protocol, salts):
        agreement, shared = ClientPin(ctap, protocol)._get_shared_secret()
        sealed = protocol.encrypt(shared, b"".join(salts))
        request = {1: agreement, 2: sealed, 3: protocol.authenticate(shared, sealed), 4: protocol.VERSION}
        output = login(ctap, credential, extensions={"hmac-secret": request}).auth_data.extensions["hmac-secret"]
        assert len(output) == 32 * len(salts) + (16 if protocol.VERSION == 2 else 0)
        return protocol.decrypt(shared, output)

    first = derive(ctap, PinProtocolV2(), salts)
    assert first[:32] != first[32:]
    assert derive(ctap, PinProtocolV1(), salts) == first
    assert derive(ctap, PinProtocolV1(), salts[1:]) == first[32:]
    assert derive(connect(Flipper(files)), PinProtocolV2(), salts[:1]) == first[:32]


def check_aes_model():
    """Checks that the register order of Aes1 matches the real device, using the firmware's CTR code and test values.

    crypto_key_init_bswap and furi_hal_crypto_process_block_bswap in furi_hal_crypto.c apply __builtin_bswap32
    to words in memory before writing the registers. The result must be furi_hal_crypto_ctr_1 in furi_hal_crypto_tests.c.
    """

    def swapped(data):
        words = struct.unpack(f"<{len(data) // 4}I", data)
        return [int.from_bytes(word.to_bytes(4, "little"), "big") for word in words]

    key = bytes.fromhex("776BEFF2851DB06F4C8A0542C8696F6C6A81AF1EEC96B4D37FC1D689E6C1C104")
    aes = Aes1(swapped(key), swapped(bytes.fromhex("00000060DB5672C97AA8F0B200000001")), modes.CTR)
    out = aes.process(swapped(b"Single block msg"))
    assert struct.pack(">4I", *out) == bytes.fromhex("145AD01DBF824EC7560863DC71E3E0C0")


ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def private_key(values, credential):
    """Finds a private key anywhere in values by checking against the public key."""
    point = credential.public_key[-2], credential.public_key[-3]
    numbers = (int.from_bytes(values[i : i + 32]) for i in range(len(values) - 31))
    candidates = (ec.derive_private_key(n, ec.SECP256R1()) for n in numbers if 0 < n < ORDER)
    return next(
        key.private_numbers().private_value
        for key in candidates
        if (n := key.public_key().public_numbers()) and (n.x.to_bytes(32), n.y.to_bytes(32)) == point
    )


def test_no_secrets_left():
    """After signing, no private key, k or inverse of k remains in memory, and intermediate values stay within reach of clear_stack.

    k is computed back from the signature and the private key.
    """
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    credential = register(ctap, rk=True)
    secret = private_key(b"".join(stored_values(files).values()), credential)
    check_no_secrets_left(flipper, lambda: login(ctap, credential), secret)


def test_no_split_secrets_left():
    """For SSH keys, neither the credential ID nor the keys derived from it remain, even if signing is never reached."""
    files = {}
    flipper = Flipper(files)
    ctap = connect(flipper)
    site = "ssh:home-server"  # long enough for the credential ID to fit whole in one packet
    credential = ssh_register(ctap, site, extensions={"credProtect": 3})  # there is no PIN, so using it is rejected after decryption
    secrets = [credential.credential_id, private_key(split_plaintext(files, credential), credential).to_bytes(32)]
    extracted = hmac.digest(bytes(32), credential.credential_id, "sha256")
    secrets += [extracted, *(hmac.digest(extracted, b"iruka split " + info + b"\1", "sha256") for info in (b"encryption", b"authentication"))]

    def check():
        memory = bytes(flipper.uc.mem_read(HEAP, HEAP_SIZE) + flipper.uc.mem_read(STACK, flipper.stack_size))
        assert [i for i, value in enumerate(secrets) for form in (value, value[::-1], swap_words(value)) if form in memory] == []

    check()
    raises(CtapError.ERR.NO_CREDENTIALS, ssh_login, ctap, credential, site)
    check()
    credential = ssh_register(ctap, site)
    secret = private_key(split_plaintext(files, credential), credential)
    check_no_secrets_left(flipper, lambda: ssh_login(ctap, credential, site), secret)
    secrets = [credential.credential_id]
    check()


def check_no_secrets_left(flipper, sign, secret):
    order = ORDER
    untouched, fill, clear = [], flipper.furi_hal_random_fill_buf, flipper.memset

    def paint(buffer, length, *_):  # signing starts by taking random numbers
        flipper.uc.mem_write(STACK, PAINT * (flipper.uc.reg_read(UC_ARM_REG_SP) - STACK))
        fill(buffer, length)

    def check(target, value, length, *_):
        if length == 768:  # clear_stack
            below = bytes(flipper.uc.mem_read(STACK, target - STACK))
            untouched.append(below == PAINT * len(below))
        return clear(target, value, length)

    replace_stub(flipper, "furi_hal_random_fill_buf", paint)
    replace_stub(flipper, "memset", check)
    for _ in range(3):
        assertion = sign()
        r, s = decode_dss_signature(assertion.signature)
        digest = int.from_bytes(hashlib.sha256(assertion.auth_data + HASH).digest())
        k = (digest + r * secret) * pow(s, -1, order) % order
        memory = bytes(flipper.uc.mem_read(HEAP, HEAP_SIZE) + flipper.uc.mem_read(STACK, flipper.stack_size))
        for name, value in ("private key", secret), ("k", k), ("inverse of k", pow(k, -1, order)):
            for scale in range(-2, 3):  # some power of 2^256 is a factor during Montgomery multiplication
                number = value * pow(2, 256 * scale, order) % order
                for form in (number.to_bytes(32), number.to_bytes(32, "little"), swap_words(number.to_bytes(32))):
                    assert form not in memory, (name, scale)
    assert untouched == [True] * 3, untouched


def test_bad_platform_keys():
    """A PIN request with a public key that is not on the curve is rejected before its contents are examined."""
    ctap = connect(Flipper({}))
    n = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_numbers()
    x, y, top = n.x.to_bytes(32), n.y.to_bytes(32), b"\xff" * 32
    zero, one = bytes(32), bytes(31) + b"\1"
    for protocol in PinProtocolV1(), PinProtocolV2():
        for point in (zero, zero), (one, one), (x, (n.y + 1).to_bytes(32)), (y, x), (top, y), (top, top):
            key = {1: 2, 3: -25, -1: 1, -2: point[0], -3: point[1]}
            request = {
                "key_agreement": key,
                "new_pin_enc": bytes(80)[protocol.VERSION * 16 - 32 :],
                "pin_uv_param": bytes(16),
            }
            raises(CtapError.ERR.INVALID_PARAMETER, ctap.client_pin, protocol.VERSION, 3, **request)


def test_aes_failure_stops():
    """If AES1 stops responding, the app halts without sending unencrypted data to the PC or the SD card."""
    files = {}
    ctap = connect(Flipper(files))
    credential = register(ctap)
    for action in (lambda ctap: login(ctap, credential), lambda ctap: register(ctap, rk=True)):
        for fails_after in range(1000):
            after = dict(files)
            flipper = Flipper(after)
            ctap = connect(flipper)
            flipper.aes_fails_after = fails_after
            try:
                action(ctap)
                break
            except Crash:
                assert not [packet for packet in flipper.outbox if packet[4] == 0x90], fails_after
                stored_values(after)  # everything written is properly encrypted
        assert fails_after > 0


def test_wrong_aes_stops_at_start():
    """On firmware where AES1 behaves differently, the app stops before it starts saving in a different format."""
    files = {}
    register(connect(Flipper(files)), rk=True)
    before, right = dict(files), Aes1.process

    def swap(words):
        return struct.unpack("<4I", struct.pack(">4I", *words))

    def input_swapped(aes, words, decrypt=False):
        return right(aes, swap(words), decrypt)

    def output_swapped(aes, words, decrypt=False):
        return swap(right(aes, words, decrypt))

    def chain_lost(aes, words, decrypt=False):
        aes.engine = None
        return right(aes, words, decrypt)

    def decryption_broken(aes, words, decrypt=False):
        return swap(right(aes, words, decrypt)) if decrypt else right(aes, words)

    for wrong in input_swapped, output_swapped, chain_lost, decryption_broken:
        with patch.object(Aes1, "process", wrong):
            assert Flipper(files).redraw()[0] == "Device key error", wrong
        assert files == before


def test_device_key_failure():
    """If the unique key is unavailable, the app stops before saving with a key made from public values."""
    crypto = "furi_hal_crypto_"

    def fails(self, *_):
        if name.endswith("unload_key"):
            self.aes = None
        return False

    for name in (
        "furi_hal_bt_is_alive",
        crypto + "enclave_ensure_key",
        crypto + "enclave_load_key",
        crypto + "encrypt",
        crypto + "enclave_unload_key",
    ):
        files = {}
        with patch.object(Flipper, name, fails):
            assert Flipper(files).redraw()[0] == "Device key error", name
        assert not files


def measure_cycles():
    flipper = Flipper({}, count_cycles=True)
    ctap = connect(flipper)
    marks = [flipper.instructions]
    credential = register(ctap)
    marks.append(flipper.instructions)
    login(ctap, credential)
    marks.append(flipper.instructions)
    ClientPin(ctap, PinProtocolV2()).set_pin("1234")
    marks.append(flipper.instructions)
    for name, start, end in zip(("registration", "sign-in", "PIN setup"), marks, marks[1:]):
        print(f"{name}: about {(end - start) / 1e6:.0f}M instructions (at least {(end - start) / 64e6:.1f} s at 64 MHz)")


if __name__ == "__main__":
    subprocess.run(["mise", "exec", "--", "cargo", "build", "--release"], cwd=FAP.parents[3], check=True)
    for name, test in list(globals().items()):
        if name.startswith("test_"):
            test()
            print("ok", name)
    flipper = Flipper({})
    print(f"loaded size              {flipper.loaded:,} bytes")
    print(f"peak stack               {Flipper.max_stack:,} / {flipper.stack_size:,} bytes")
    print(f"peak heap                {Flipper.max_heap:,} bytes")
    print(f"app part of GUI thread   {Flipper.max_draw_stack:,} / 2,048 bytes")
    print(f"app part of NFC thread   {Flipper.max_nfc_stack:,} / 8,192 bytes")
    assert Flipper.max_nfc_stack < 2048, "too little is left for the firmware"
    assert Flipper.max_stack + 1024 <= flipper.stack_size, "no room is left for interrupts and the like"
    assert Flipper.max_heap < 12800, "heap use grew well beyond the value in README.md"
    if "--cycles" in sys.argv:
        measure_cycles()
