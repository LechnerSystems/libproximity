// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checks that the compiled code of layer 3 neither branches on a secret nor uses one as an address.
//!
//! The tests mark secrets as uninitialised memory of valgrind memcheck. Memcheck follows every bit that is
//! computed from them and reports each jump and each address that depends on one. It counts instructions, not
//! time, so the result is the same on a loaded machine. What becomes public on purpose is declared so at one
//! point: [`reveal`](super::reveal) for the result of a comparison, [`publish`] for a value that leaves the
//! device or the API.
//!
//! Without valgrind the tests are ignored, and fail if they are run anyway. This command runs them from the root
//! of the repository, with the optimizer settings of a release:
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
//! CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="valgrind -q --error-limit=no --suppressions=src/pairing/constant_time.supp" \
//! cargo test --release -p libproximity --features pairing --lib --locked constant_time -- --ignored --test-threads=1
//! ```
//!
//! On arm64 the variable is `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER`.
//!
//! Three reports in the output of a passing run belong to the `positive_control_` functions. The line tables
//! change no code. valgrind needs them for its reports and for the names in `constant_time.supp`, which lists
//! the branches inside the cryptography crates that are accepted, with the reason for each.
//!
//! Not covered:
//!
//! - The way from a position to cells (`cells.rs`, the sticky rule). It computes with floating-point numbers
//!   and branches on them, so its duration depends on the position.
//! - The number of candidate cells of A, for the same reason.
//! - Signatures. ML-DSA rejects and repeats by design (FIPS 204), which memcheck cannot tell from a leak.
//! - `Peer::verified_by_digits`. It filters and formats digits of public keys.
//! - `PetServerState::from_bytes`. It checks the range of every stored `r_i` and goes the same way for every
//!   valid state.
//! - Instructions whose duration depends on their operands, such as a division, and every effect below the
//!   instruction set.
//! - Code for other processors, and code that the crates choose for instructions valgrind does not offer, such
//!   as the SHA extensions. The tests run in a build of the crate for tests, not in the published library.
#![allow(unsafe_code)]

use core::arch::asm;
use core::hint::black_box;
use std::sync::OnceLock;
use subtle::{Choice, ConstantTimeEq};

/// Client requests of valgrind (manual of valgrind, "The Client Request mechanism"): core requests, then those
/// of memcheck, which count from the letters `MC` in the two upper bytes.
const RUNNING_ON_VALGRIND: usize = 0x1001;
const COUNT_ERRORS: usize = 0x1201;
const MEMCHECK: usize = 0x4D43_0000;
const MAKE_MEM_UNDEFINED: usize = MEMCHECK + 1;
const MAKE_MEM_DEFINED: usize = MEMCHECK + 2;
const GET_VBITS: usize = MEMCHECK + 8;

/// Sends one request to valgrind. Returns 0 on a plain processor, where the instructions do nothing.
#[cfg(target_arch = "x86_64")]
fn request(code: usize, args: [usize; 3]) -> usize {
    let block: [usize; 6] = [code, args[0], args[1], args[2], 0, 0];
    let mut result = 0;
    // SAFETY: the four rotations add up to 128 bits and the exchange names one register twice, so on a
    // processor the block changes nothing but the flags, which `asm!` treats as overwritten. Under valgrind it
    // reads the six words of `block`, which live until after the call, and writes `rdx`. The requests used here
    // change or read what memcheck knows about memory. GET_VBITS also writes to its second argument, see
    // `is_secret`. The block does not touch the stack.
    unsafe {
        asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") block.as_ptr(),
            inout("rdx") result,
            options(nostack),
        );
    }
    result
}

/// The same for arm64, with the sequence valgrind knows there.
#[cfg(target_arch = "aarch64")]
fn request(code: usize, args: [usize; 3]) -> usize {
    let block: [usize; 6] = [code, args[0], args[1], args[2], 0, 0];
    let mut result = 0;
    // SAFETY: the four rotations add up to 128 bits and the `orr` writes a register to itself, so on a processor
    // the block changes nothing. Under valgrind it reads the six words of `block`, which live until after the
    // call, and writes `x3`. For the requests see above. The block does not touch the stack.
    unsafe {
        asm!(
            "ror x12, x12, #3",
            "ror x12, x12, #13",
            "ror x12, x12, #51",
            "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") block.as_ptr(),
            inout("x3") result,
            options(nostack),
        );
    }
    result
}

/// Number of reports of memcheck so far, repeated ones included and suppressed ones not.
fn reports() -> usize {
    request(COUNT_ERRORS, [0; 3])
}

/// Marks `data` as secret. The values stay as they are.
pub(super) fn make_secret<T: Copy>(data: &mut [T]) {
    let at = data.as_mut_ptr().expose_provenance();
    request(MAKE_MEM_UNDEFINED, [at, size_of_val(data), 0]);
}

/// Whether memcheck takes any bit of `data` as secret. The question itself is not reported.
pub(super) fn is_secret<T: Copy>(data: &[T]) -> bool {
    let mut bits = vec![0u8; size_of_val(data)];
    let from = data.as_ptr().expose_provenance();
    // The request writes one byte to `bits` for every byte of `data`.
    let to = bits.as_mut_ptr().expose_provenance();
    let status = request(GET_VBITS, [from, to, bits.len()]);
    assert_eq!(status, 1, "memcheck could not read the state of the memory");
    black_box(bits).iter().any(|&b| b != 0)
}

/// Declares that `data` is public from here on. Fails if it was not computed from a secret: then the marks got
/// lost on the way, and the code before this point ran without a check.
pub(super) fn publish<T: Copy>(data: &mut [T]) {
    assert!(
        is_secret(data),
        "no secret reached this value, so the test before it proves nothing"
    );
    make_public(data);
}

/// Like [`publish`], for a value that may have been public before.
pub(super) fn make_public<T: Copy>(data: &mut [T]) {
    let at = data.as_mut_ptr().expose_provenance();
    request(MAKE_MEM_DEFINED, [at, size_of_val(data), 0]);
}

/// The hook of [`reveal`](super::reveal). Without valgrind it returns its argument.
pub(super) fn declassified(result: Choice) -> Choice {
    let mut result = [result];
    make_public(&mut result);
    result[0]
}

/// Runs `f` and fails if memcheck reports a branch on a secret or an address from one inside it. Memcheck
/// prints where.
pub(super) fn assert_constant_time<R>(what: &str, f: impl FnOnce() -> R) -> R {
    assert_ne!(
        request(RUNNING_ON_VALGRIND, [0; 3]),
        0,
        "this test proves nothing without valgrind, see the command in pairing/constant_time.rs"
    );
    // The first check of a process shows that memcheck reports a leak with the options of this run.
    static CONTROL: OnceLock<usize> = OnceLock::new();
    assert_ne!(
        *CONTROL.get_or_init(positive_control_branch),
        0,
        "memcheck did not report the leak of the positive control"
    );
    let before = reports();
    let result = f();
    let found = reports() - before;
    assert_eq!(
        found, 0,
        "{what} depends on a secret, see valgrind's report"
    );
    result
}

/// Compares two secrets with an early exit and returns the number of reports. Must not be 0.
#[inline(never)]
fn positive_control_branch() -> usize {
    let (mut a, b) = ([7u8; 32], [7u8; 32]);
    make_secret(&mut a);
    let before = reports();
    let equal = a.iter().zip(&b).all(|(x, y)| x == y);
    if equal {
        black_box(());
    }
    black_box(equal);
    reports() - before
}

/// Reads a table at a secret index and returns the number of reports. Must not be 0.
#[inline(never)]
fn positive_control_address() -> usize {
    let mut index = [3u8];
    make_secret(&mut index);
    let table = black_box([5u8; 256]);
    let before = reports();
    black_box(table[usize::from(index[0])]);
    reports() - before
}

/// The method itself: it reports both kinds of leaks and accepts a comparison in constant time.
#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_check_reports_leaks() {
    let equal = assert_constant_time("ct_eq", || {
        let (mut a, b) = ([7u8; 32], [7u8; 32]);
        make_secret(&mut a);
        super::reveal(a.ct_eq(&b))
    });
    assert!(equal);
    assert_ne!(positive_control_branch(), 0);
    assert_ne!(positive_control_address(), 0);
    let mut public = [1u8; 4];
    assert!(!is_secret(&public));
    make_secret(&mut public[3..]);
    assert!(is_secret(&public));
    publish(&mut public);
    assert!(!is_secret(&public));
}

/// The fingerprint a person scanned or an application pinned against the one of a received key. The
/// fingerprint is a hash of a public key. The whitepaper still promises the comparison in constant time.
#[test]
#[ignore = "needs valgrind, see pairing/constant_time.rs"]
fn constant_time_fingerprints() {
    use super::identity::{self, Peer};
    let (key, _) = identity::generate().unwrap();
    for change in [0, 1] {
        let mut stored = key.fingerprint();
        stored[0] ^= change;
        make_secret(&mut stored);
        let pin = assert_constant_time("check_pin", || {
            identity::check_pin(Some(stored), &key).is_ok()
        });
        let qr = assert_constant_time("Peer::verified_by_qr", || {
            Peer::verified_by_qr(key.clone(), &stored).is_ok()
        });
        assert_eq!((pin, qr), (change == 0, change == 0));
    }
}
