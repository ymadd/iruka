//! P-256 point multiplication and ECDSA signing. The arithmetic is in `p256.s`.

use alloc::boxed::Box;
use core::cell::UnsafeCell;

/// Sixteen 256-bit numbers, low byte first. r12 = curve coefficient b, r13 and r14 = the point to multiply, r15 = 1.
#[repr(C, align(4))]
struct Registers([[u8; 32]; 16]);

unsafe extern "C" {
    /// Sets everything to 0, then puts b, the base point coordinates and 1 into r12 to r15.
    fn p256_reset(r: *mut Registers);
    /// Writes the coordinates of r3 times the point (r13, r14) to r0 and r1.
    /// Returns false if the point is not on the curve or a coordinate is not below p.
    fn p256_multiply(r: *mut Registers) -> bool;
    /// From r0 = the x coordinate of kG, r2 = k, r4 = private key and r5 = hash, writes the signature (r, s) to r0 and r1.
    /// Returns 0 if either is 0.
    fn p256_sign(r: *mut Registers) -> u32;
    /// Whether the value is at least 1 and below the group order.
    fn p256_is_scalar(value: *const [u8; 32]) -> bool;
    fn p256_reverse(from: *const [u8; 32], to: *mut [u8; 32]);
}

core::arch::global_asm!(include_str!("p256.s"), options(raw));

/// The workspace. Secret values remain in it, so it is erased when dropped.
pub struct Machine(Box<UnsafeCell<Registers>>);

impl Machine {
    /// The point to multiply starts as the base point.
    #[inline(never)]
    pub fn new() -> Self {
        let mut machine = Box::new_uninit();
        unsafe {
            p256_reset(machine.as_mut_ptr() as *mut Registers);
            Self(machine.assume_init())
        }
    }

    fn register(&self, index: usize) -> *mut [u8; 32] {
        self.0.get().cast::<[u8; 32]>().wrapping_add(index)
    }

    /// Stores a number given high byte first.
    pub fn write(&self, index: usize, bytes: &[u8; 32]) {
        unsafe { p256_reverse(bytes, self.register(index)) };
    }

    /// Reads a number high byte first.
    pub fn read(&self, index: usize, bytes: &mut [u8; 32]) {
        unsafe { p256_reverse(self.register(index), bytes) };
    }

    /// Writes the coordinates of scalar times the point (r13, r14) to r0 and r1. Returns false if the point is invalid.
    #[must_use]
    pub fn multiply(&self, scalar: &[u8; 32]) -> bool {
        unsafe {
            *self.register(3) = *scalar;
            p256_multiply(self.0.get())
        }
    }

    /// Makes the product r0, r1 the next point to multiply, r13, r14.
    pub fn keep_point(&self) {
        unsafe { *self.register(13).cast::<[[u8; 32]; 2]>() = *self.register(0).cast() };
    }

    /// From r0 = the x coordinate of kG and r5 = hash, writes the signature (r, s) to r0 and r1.
    /// Returns false if either is 0.
    #[must_use]
    pub fn sign(&self, secret: &[u8; 32], k: &[u8; 32]) -> bool {
        unsafe {
            *self.register(2) = *k;
            *self.register(4) = *secret;
            p256_sign(self.0.get()) != 0
        }
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        unsafe { p256_reset(self.0.get()) };
    }
}

/// Whether the value is at least 1 and below the group order.
pub fn is_scalar(value: &[u8; 32]) -> bool {
    unsafe { p256_is_scalar(value) }
}

/// Converts to and from high-byte-first form (the same operation both ways).
pub fn reverse(from: &[u8; 32], to: &mut [u8; 32]) {
    unsafe { p256_reverse(from, to) };
}
