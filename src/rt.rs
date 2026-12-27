//! App entry point, manifest and allocator. Keeps only what is needed, in place of flipperzero-rt / flipperzero-alloc.

use core::alloc::{GlobalAlloc, Layout};
use core::arch::global_asm;

use flipperzero_sys as sys;

/// The manifest read by the loader (same layout as application_manifest.h in the firmware).
#[cfg(not(feature = "ufbt"))]
#[repr(C, packed)]
struct Manifest {
    magic: u32,
    version: u32,
    api: u32,
    target: u16,
    stack_size: u16,
    app_version: u32,
    name: [u8; 32],
    has_icon: u8,
    icon: [u8; 32],
}

/// The dolphin and key icon in the app menu. 10x10, 2 bytes per row, leftmost dot in the lowest bit.
/// The leading 0 means "not compressed".
#[cfg(not(feature = "ufbt"))]
#[rustfmt::skip]
const ICON: [u8; 32] = {
    let mut icon = [0; 32];
    let rows: [u16; 10] = [
        0b0000010000, //     #
        0b0011111100, //   ######
        0b0101111110, //  ###### #
        0b1111001111, // ####  ####
        0b0000000101, // # #
        0b0000000000,
        0b0000000110, //  ##
        0b1111111001, // #  #######
        0b0101001001, // #  #  # #
        0b0000000110, //  ##
    ];
    let mut y = 0;
    while y < rows.len() {
        [icon[1 + 2 * y], icon[2 + 2 * y]] = rows[y].to_le_bytes();
        y += 1;
    }
    icon
};

#[cfg(not(feature = "ufbt"))]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".fapmeta")]
static FAP_MANIFEST: Manifest = Manifest {
    magic: 0x5247_4448,
    version: 1,
    api: sys::API_VERSION,
    target: 7,
    // At most about 4 KB is used (including firmware functions).
    // The rest is for interrupts and overflow detection
    stack_size: 6 * 1024,
    app_version: 1,
    name: *b"Iruka Passkey\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    has_icon: 1,
    icon: ICON,
};

/// `Nfc`'s Drop waits for the NFC thread to end, so there is nothing to wait for here.
#[unsafe(no_mangle)]
extern "C" fn _start(args: *mut u8) -> i32 {
    crate::main(args)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    sys::crash!("Rust panic")
}

struct FuriAlloc;

/// The firmware's malloc returns 8-byte aligned, zeroed memory, and halts the device when out of memory (memmgr_heap.c).
unsafe impl GlobalAlloc for FuriAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > 8 {
            return core::ptr::null_mut();
        }
        unsafe { sys::malloc(layout.size() as u32).cast() }
    }

    unsafe fn dealloc(&self, block: *mut u8, _: Layout) {
        unsafe { sys::free(block.cast()) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { self.alloc(layout) }
    }
}

#[global_allocator]
static ALLOCATOR: FuriAlloc = FuriAlloc;

// Copying and clearing borrow the firmware's functions. tools/link.py removes the fw_ prefix.
// __aeabi_memset takes its arguments in a different order from C's memset (size first, then value).
global_asm!(
    r#"
    .macro alias names:vararg
    .irp name, \names
    .globl \name
    .type \name, %function
    .thumb_func
    \name:
    .endr
    .endm

    .section .text.fw_mem, "ax", %progbits
    .p2align 2
    alias __aeabi_memset, __aeabi_memset4, __aeabi_memset8
    mov r3, r1
    mov r1, r2
    mov r2, r3
    b 1f
    alias __aeabi_memclr, __aeabi_memclr4, __aeabi_memclr8
    mov r2, r1
    movs r1, #0
1:  alias memset
    b.w fw_memset
    alias memcpy, __aeabi_memcpy, __aeabi_memcpy4, __aeabi_memcpy8
    b.w fw_memcpy
    alias memmove, __aeabi_memmove, __aeabi_memmove4, __aeabi_memmove8
    b.w fw_memmove
    alias memcmp
    b.w fw_memcmp
    "#
);
