// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checks that the C ABI leaves no secret in heap memory it frees. A move out of a handle copies the bytes and
//! leaves the old ones in place, and the padding of a handle can hold older copies. Which of the two shows
//! depends on the build profile, so run this test with `--release` too. The allocator below looks for the
//! secret in every block before it is freed.
#![cfg(all(feature = "pairing", not(miri)))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use proximity::*;

const NEEDLE_LEN: usize = 32;

struct Needle(UnsafeCell<[u8; NEEDLE_LEN]>);
// Written only while ARMED is false, read only while it is true.
unsafe impl Sync for Needle {}

static NEEDLE: Needle = Needle(UnsafeCell::new([0; NEEDLE_LEN]));
static ARMED: AtomicBool = AtomicBool::new(false);
static HITS: AtomicUsize = AtomicUsize::new(0);
/// The scanner has one needle, so the tests run one after the other.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Scan;

unsafe impl GlobalAlloc for Scan {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::Acquire) && layout.size() >= NEEDLE_LEN {
            let needle = unsafe { &*NEEDLE.0.get() };
            let data = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            if data.windows(NEEDLE_LEN).any(|w| w == needle) {
                HITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static GLOBAL: Scan = Scan;

const NOW: u64 = 1_700_000_000;

fn arm(needle: &[u8]) {
    ARMED.store(false, Ordering::Release);
    unsafe { (*NEEDLE.0.get()).copy_from_slice(&needle[..NEEDLE_LEN]) };
    HITS.store(0, Ordering::Relaxed);
    ARMED.store(true, Ordering::Release);
}

fn disarm() -> usize {
    ARMED.store(false, Ordering::Release);
    HITS.load(Ordering::Relaxed)
}

fn empty() -> lp_buffer {
    lp_buffer {
        ptr: ptr::null_mut(),
        len: 0,
    }
}

unsafe fn copy_and_free(buf: lp_buffer) -> Vec<u8> {
    let out = unsafe { std::slice::from_raw_parts(buf.ptr, buf.len) }.to_vec();
    unsafe { lp_buffer_free(buf) };
    out
}

struct Side {
    id: Vec<u8>,
    signed: Vec<u8>,
    kem: *mut lp_secret,
}

unsafe fn side() -> Side {
    unsafe {
        let (mut id, mut kem_public, mut signed) = (empty(), empty(), empty());
        let (mut id_secret, mut kem) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(lp_identity_generate(&mut id, &mut id_secret), 0);
        assert_eq!(lp_kem_keypair(&mut kem_public, &mut kem), 0);
        assert_eq!(
            lp_identity_sign_bundle(
                id_secret,
                kem_public.ptr,
                kem_public.len,
                NOW - 10,
                NOW + 10,
                &mut signed
            ),
            0
        );
        lp_secret_free(id_secret);
        lp_buffer_free(kem_public);
        Side {
            id: copy_and_free(id),
            signed: copy_and_free(signed),
            kem,
        }
    }
}

#[test]
fn no_secret_left_in_freed_memory() {
    let _serial = serial();
    unsafe {
        // k_AB taken by lp_pet_chains, then the emptied handle freed.
        let k_ab = [0x5a_u8; 32];
        let mut key = ptr::null_mut();
        assert_eq!(lp_secret_from_channel(k_ab.as_ptr(), 1, &mut key), 0);
        let config = lp_pet_config {
            side_m: 4000,
            radius_m: 1000,
            margin_m: 500,
            slot_s: 60,
            canaries: 7,
            not_after_unix_s: NOW + 86400,
            min_interval_s: 300,
            allow_unverified: 1,
        };
        let (mut respond, mut ask) = (ptr::null_mut(), ptr::null_mut());
        arm(&k_ab);
        assert_eq!(
            lp_pet_chains(
                key,
                [1; 16].as_ptr(),
                &config,
                NOW,
                ptr::null_mut(),
                &mut respond,
                &mut ask
            ),
            0
        );
        lp_secret_free(key);
        lp_pet_chain_free(respond);
        lp_pet_chain_free(ask);
        assert_eq!(
            disarm(),
            0,
            "k_AB left behind by lp_pet_chains or lp_secret_free"
        );

        // A's static KEM secret inside the state of lp_ake_start, used up by lp_ake_finish.
        let (alice, bob) = (side(), side());
        let mut export = empty();
        assert_eq!(lp_secret_export(alice.kem, &mut export), 0);
        let alice_scalar = copy_and_free(export)[3..3 + NEEDLE_LEN].to_vec();
        // An exchange A gives up: freeing the state must erase A's state as well.
        let (mut abandoned, mut abandoned_msg) = (ptr::null_mut(), empty());
        arm(&alice_scalar);
        assert_eq!(
            lp_ake_start(
                LP_PURPOSE_PEER,
                alice.kem,
                alice.signed.as_ptr(),
                alice.signed.len(),
                alice.id.as_ptr(),
                alice.id.len(),
                LP_PEER_UNVERIFIED,
                bob.id.as_ptr(),
                bob.id.len(),
                ptr::null(),
                0,
                bob.signed.as_ptr(),
                bob.signed.len(),
                NOW,
                &mut abandoned,
                &mut abandoned_msg,
            ),
            0
        );
        lp_ake_state_free(abandoned);
        assert_eq!(
            disarm(),
            0,
            "A's KEM secret left behind by lp_ake_state_free"
        );
        lp_buffer_free(abandoned_msg);

        let (mut alice_state, mut bob_state) = (ptr::null_mut(), ptr::null_mut());
        let (mut init, mut resp, mut confirm) = (empty(), empty(), empty());
        arm(&alice_scalar);
        assert_eq!(
            lp_ake_start(
                LP_PURPOSE_PEER,
                alice.kem,
                alice.signed.as_ptr(),
                alice.signed.len(),
                alice.id.as_ptr(),
                alice.id.len(),
                LP_PEER_UNVERIFIED,
                bob.id.as_ptr(),
                bob.id.len(),
                ptr::null(),
                0,
                bob.signed.as_ptr(),
                bob.signed.len(),
                NOW,
                &mut alice_state,
                &mut init,
            ),
            0
        );
        assert_eq!(
            lp_ake_respond(
                LP_PURPOSE_PEER,
                bob.kem,
                bob.signed.as_ptr(),
                bob.signed.len(),
                bob.id.as_ptr(),
                bob.id.len(),
                LP_PEER_UNVERIFIED,
                alice.id.as_ptr(),
                alice.id.len(),
                ptr::null(),
                0,
                alice.signed.as_ptr(),
                alice.signed.len(),
                init.ptr,
                init.len,
                NOW,
                &mut bob_state,
                &mut resp,
            ),
            0
        );
        let (mut alice_key, mut bob_key) = (ptr::null_mut(), ptr::null_mut());
        let (mut pair_id, mut bob_pair_id) = ([0u8; 16], [0u8; 16]);
        assert_eq!(
            lp_ake_finish(
                alice_state,
                resp.ptr,
                resp.len,
                &mut alice_key,
                pair_id.as_mut_ptr(),
                &mut confirm
            ),
            0
        );
        lp_ake_state_free(alice_state);
        assert_eq!(disarm(), 0, "A's KEM secret left behind by lp_ake_finish");

        // B's copy of k_AB inside the state of lp_ake_respond, used up by lp_ake_confirm.
        let mut export = empty();
        assert_eq!(lp_secret_export(alice_key, &mut export), 0);
        let k_ab = copy_and_free(export)[5..5 + NEEDLE_LEN].to_vec();
        arm(&k_ab);
        assert_eq!(
            lp_ake_confirm(
                bob_state,
                confirm.ptr,
                confirm.len,
                &mut bob_key,
                bob_pair_id.as_mut_ptr()
            ),
            0
        );
        lp_ake_state_free(bob_state);
        lp_secret_free(bob_key);
        lp_secret_free(alice_key);
        assert_eq!(disarm(), 0, "k_AB left behind by lp_ake_confirm");
        assert_eq!(pair_id, bob_pair_id);

        for buf in [init, resp, confirm] {
            lp_buffer_free(buf);
        }
        lp_secret_free(alice.kem);
        lp_secret_free(bob.kem);
    }
}

/// The exports of the bridge, which the bindings call, erase their copy of the secret when it is dropped.
#[test]
fn no_secret_left_by_a_bridge_export() {
    let _serial = serial();
    let mut bytes = [0x6b_u8; 32];
    let needle = bytes;
    let mut key = bridge::Secret::from_channel(&mut bytes, true).unwrap();
    arm(&needle);
    let export = key.export().unwrap();
    assert_eq!(export[5..5 + NEEDLE_LEN], needle);
    drop(export);
    assert_eq!(disarm(), 0, "the pair key left behind by Secret::export");

    let config = bridge::PetConfig {
        side_m: 4000,
        radius_m: 1000,
        margin_m: 500,
        slot_s: 60,
        canaries: 7,
        not_after_unix_s: NOW + 86400,
        min_interval_s: 300,
        allow_unverified: 1,
    };
    let (respond, _) = bridge::pet_chains(&mut key, &[1; 16], &config, NOW, None).unwrap();
    let export = respond.export().unwrap();
    // The chain key is the last field of the export.
    let chain_key = export[export.len() - NEEDLE_LEN..].to_vec();
    drop(export);
    arm(&chain_key);
    drop(respond.export().unwrap());
    assert_eq!(disarm(), 0, "the chain key left behind by Chain::export");
}

/// The chain key inside a client: moved in by `lp_pet_client_new`, copied by a tick, an export and an import,
/// erased by `lp_pet_client_free`.
#[test]
fn no_chain_key_left_by_a_client() {
    let _serial = serial();
    unsafe {
        let mut key = ptr::null_mut();
        assert_eq!(lp_secret_from_channel([0x3c; 32].as_ptr(), 1, &mut key), 0);
        let config = lp_pet_config {
            side_m: 4000,
            radius_m: 1000,
            margin_m: 500,
            slot_s: 60,
            canaries: 7,
            not_after_unix_s: NOW + 86400,
            min_interval_s: 300,
            allow_unverified: 1,
        };
        let (mut respond, mut ask) = (ptr::null_mut(), ptr::null_mut());
        let pair_id = [1; 16];
        assert_eq!(
            lp_pet_chains(
                key,
                pair_id.as_ptr(),
                &config,
                NOW,
                ptr::null_mut(),
                &mut respond,
                &mut ask
            ),
            0
        );
        lp_secret_free(key);
        // The chain key is the last field of the export.
        let mut export = empty();
        assert_eq!(lp_pet_chain_export(respond, &mut export), 0);
        let export = copy_and_free(export);
        let chain_key = export[export.len() - NEEDLE_LEN..].to_vec();

        // A server key from fixed bytes, as in smoke.c.
        let mut k_c_bytes = [0x11_u8; 85];
        k_c_bytes[..5].copy_from_slice(&[4, 0x19, LP_PURPOSE_SERVER, 0, 1]);
        let (mut k_c, mut server_key) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(
            lp_secret_import(
                LP_SECRET_SERVER_EXCHANGE_KEY,
                k_c_bytes.as_ptr(),
                k_c_bytes.len(),
                &mut k_c
            ),
            0
        );
        assert_eq!(
            lp_pet_server_key_new(k_c, (NOW / 86400) as u32, &mut server_key),
            0
        );
        lp_secret_free(k_c);

        arm(&chain_key);
        let (mut client, mut restored) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(lp_pet_client_new(respond, ask, server_key, &mut client), 0);
        lp_pet_chain_free(respond);
        lp_pet_chain_free(ask);
        let (mut responder, mut initiator, mut dropped) = (empty(), empty(), false);
        let t = (NOW / 300 + 1) * 300 + 7;
        assert_eq!(
            lp_pet_client_tick(
                client,
                1,
                48.2082,
                16.3738,
                t,
                &mut responder,
                &mut initiator,
                &mut dropped
            ),
            0
        );
        lp_buffer_free(responder);
        lp_buffer_free(initiator);
        assert_eq!(disarm(), 0, "the first chain key left behind by a client");

        // The tick moved the chain on. The current key of the responding chain ends its export, at bytes 80..112
        // of the client export.
        let mut stored = empty();
        assert_eq!(lp_pet_client_export(client, &mut stored), 0);
        let current = copy_and_free(stored)[80..112].to_vec();
        assert_ne!(current, chain_key);
        arm(&current);
        let mut stored = empty();
        assert_eq!(lp_pet_client_export(client, &mut stored), 0);
        assert_eq!(
            lp_pet_client_import(stored.ptr, stored.len, &mut restored),
            0
        );
        lp_buffer_free(stored);
        lp_pet_client_free(client);
        lp_pet_client_free(restored);
        lp_secret_free(server_key);
        assert_eq!(disarm(), 0, "a chain key left behind by a client");
    }
}
