// Reticulum License
//
// Copyright (c) 2016-2025 Mark Qvist
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// - The Software shall not be used in any kind of system which includes amongst
//   its functions the ability to purposefully do harm to human beings.
//
// - The Software shall not be used, directly or indirectly, in the creation of
//   an artificial intelligence, machine learning or language model training
//   dataset, including but not limited to any use that contributes to the
//   training or development of such a model or algorithm.
//
// - The above copyright notice and this permission notice shall be included in
//   all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hkdf::Hkdf;
use once_cell::sync::Lazy;
use rmp::encode::write_uint;
use sha2::Sha256;

use crate::identity::{full_hash, HASHLENGTH};
use crate::network_stamps::{half_the_cores, search};
use crate::{log, LOG_DEBUG, LOG_ERROR};

// ── LXMF proof-of-work stamps ────────────────────────────────────────────────
//
// A direct port of `LXMF/LXStamper.py`, and the single implementation in this
// workspace. `lxmf_rust::lx_stamper` re-exports these rather than keeping its
// own copy: the algorithm is shared with the wider Reticulum network — Python's
// RNS.Discovery validates interface announces with LXMF.LXStamper — so a second
// copy is a second chance to drift out of parity, which is exactly what
// happened once already.
//
// LXMF-layer concerns that need `LXMessage` (PN stamp validation) stay in
// lxmf_rust. Everything protocol-generic lives here.
//
// Verified against Python-generated vectors in the tests below.

pub const STAMP_SIZE: usize = HASHLENGTH / 8;
pub const WORKBLOCK_EXPAND_ROUNDS: u32 = 3000;
pub const WORKBLOCK_EXPAND_ROUNDS_PN: u32 = 1000;
pub const WORKBLOCK_EXPAND_ROUNDS_PEERING: u32 = 25;

static ACTIVE_JOBS: Lazy<Mutex<HashMap<Vec<u8>, Arc<AtomicBool>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Expand `material` into the proof-of-work workblock.
///
/// Python:
/// ```text
/// workblock = b""
/// for n in range(expand_rounds):
///     workblock += hkdf(length=256, derive_from=material,
///                       salt=full_hash(material + msgpack.packb(n)))
/// ```
/// so the result is `expand_rounds * 256` bytes, NOT a single digest. The salt
/// uses msgpack's minimal uint encoding, which is what makes rounds past 127
/// line up with Python.
pub fn stamp_workblock(material: &[u8], expand_rounds: u32) -> Vec<u8> {
    let mut workblock = Vec::with_capacity(expand_rounds as usize * 256);

    for n in 0..expand_rounds as u64 {
        let mut packed_n = Vec::new();
        let _ = write_uint(&mut packed_n, n);

        let mut salt_input = Vec::with_capacity(material.len() + packed_n.len());
        salt_input.extend_from_slice(material);
        salt_input.extend_from_slice(&packed_n);
        let salt = full_hash(&salt_input);

        let hkdf = Hkdf::<Sha256>::new(Some(&salt), material);
        let mut derived = vec![0u8; 256];
        if hkdf.expand(&[], &mut derived).is_err() {
            log("HKDF expansion failed while generating stamp workblock".to_string(),
                LOG_ERROR, false, false);
            break;
        }
        workblock.extend_from_slice(&derived);
    }

    workblock
}

/// Number of leading zero bits in `full_hash(workblock || stamp)`.
pub fn stamp_value(workblock: &[u8], stamp: &[u8]) -> u32 {
    let mut material = Vec::with_capacity(workblock.len() + stamp.len());
    material.extend_from_slice(workblock);
    material.extend_from_slice(stamp);
    let hash = full_hash(&material);

    let mut value = 0u32;
    for byte in hash.iter() {
        if *byte == 0 {
            value += 8;
        } else {
            value += byte.leading_zeros();
            break;
        }
    }

    value
}

/// Whether `stamp` meets `required_value` against `workblock`.
pub fn stamp_valid(stamp: &[u8], required_value: u32, workblock: &[u8]) -> bool {
    if stamp.len() != STAMP_SIZE {
        return false;
    }
    stamp_value(workblock, stamp) >= required_value
}

/// Whether `peering_key` is worth `target_cost`, in either of LXMF's forms.
/// LXMF 1.3 makes its keys over the peering id itself, 1.1 over
/// WORKBLOCK_EXPAND_ROUNDS_PEERING rounds of it, and 1.3 takes both too.
pub fn validate_peering_key(peering_id: &[u8], peering_key: &[u8], target_cost: u32) -> bool {
    stamp_valid(peering_key, target_cost, peering_id)
        || stamp_valid(peering_key, target_cost, &stamp_workblock(peering_id, WORKBLOCK_EXPAND_ROUNDS_PEERING))
}

/// Mine a stamp for `material` meeting `stamp_cost`. Takes 2^stamp_cost tries
/// on average, on half the cores.
///
/// Returns `(None, 0)` when the search is cancelled via [`cancel_work`]: never
/// a stamp that fails its own validator. It has no time limit, as the
/// reference has none: with one of 30 s, a search slowed by other work failed
/// the message it was for (2026-11-18).
///
/// The reference hashes the whole workblock again for every try, 256 KB for an
/// upload to a propagation node. The stamp comes after it, so here it is
/// hashed once and a try costs one 64-byte block: at 23, what a node on LXMF
/// 1.3.2's defaults asks, 0.2 s on a Pixel 5 and not half an hour.
pub fn generate_stamp(material: &[u8], stamp_cost: u32, expand_rounds: u32) -> (Option<Vec<u8>>, u32) {
    log(format!("Generating stamp with cost {stamp_cost}"), LOG_DEBUG, false, false);
    let start = Instant::now();
    let workblock = stamp_workblock(material, expand_rounds);

    let stop = Arc::new(AtomicBool::new(false));
    if let Ok(mut jobs) = ACTIVE_JOBS.lock() {
        jobs.insert(material.to_vec(), Arc::clone(&stop));
    }
    // `search` counts in 1/256 of a bit, up to 100 bits.
    let stamp = search::<STAMP_SIZE>(&workblock, (stamp_cost.min(100) * 256) as u16, half_the_cores(), &stop);
    if let Ok(mut jobs) = ACTIVE_JOBS.lock() { jobs.remove(material); }

    let value = stamp.map_or(0, |stamp| stamp_value(&workblock, &stamp));
    log(format!("Stamp with value {value} generated in {:.2}s", start.elapsed().as_secs_f64()), LOG_DEBUG, false, false);

    (stamp.map(|stamp| stamp.to_vec()), value)
}

/// Ask an in-flight [`generate_stamp`] for `material` to stop.
pub fn cancel_work(material: &[u8]) {
    if let Ok(jobs) = ACTIVE_JOBS.lock() {
        if let Some(stop_flag) = jobs.get(material) {
            stop_flag.store(true, Ordering::SeqCst);
        }
    }
}

// ── Transition aid ───────────────────────────────────────────────────────────

/// The workblock this crate produced before parity with Python was restored:
/// a single 32-byte digest, iterated `expand_rounds` times.
///
/// Retained ONLY so a peer still running the old build can be recognised and
/// named in the logs. Never generate with this.
pub fn legacy_stamp_workblock(material: &[u8], expand_rounds: u32) -> Vec<u8> {
    let mut workblock = full_hash(material);
    for _ in 0..expand_rounds {
        workblock = full_hash(&workblock);
    }
    workblock
}

/// True when `stamp` fails the standard check but satisfies the legacy one —
/// i.e. the sender is running a pre-parity build. A diagnostic, never an
/// acceptance path.
pub fn is_legacy_stamp(material: &[u8], stamp: &[u8], required_value: u32, expand_rounds: u32) -> bool {
    let legacy = legacy_stamp_workblock(material, expand_rounds);
    stamp_valid(stamp, required_value, &legacy)
}

// ── Facade ───────────────────────────────────────────────────────────────────

/// Namespaced access to the functions above, for call sites that read better
/// as `LXStamper::stamp_valid(...)`. Carries no logic of its own.
pub struct LXStamper;

impl LXStamper {
    pub const STAMP_SIZE: usize = STAMP_SIZE;
    pub const WORKBLOCK_EXPAND_ROUNDS: u32 = WORKBLOCK_EXPAND_ROUNDS;
    pub const WORKBLOCK_EXPAND_ROUNDS_PN: u32 = WORKBLOCK_EXPAND_ROUNDS_PN;
    pub const WORKBLOCK_EXPAND_ROUNDS_PEERING: u32 = WORKBLOCK_EXPAND_ROUNDS_PEERING;

    #[inline]
    pub fn stamp_workblock(material: &[u8], expand_rounds: u32) -> Vec<u8> {
        stamp_workblock(material, expand_rounds)
    }
    #[inline]
    pub fn stamp_value(workblock: &[u8], stamp: &[u8]) -> u32 {
        stamp_value(workblock, stamp)
    }
    #[inline]
    pub fn stamp_valid(stamp: &[u8], required_value: u32, workblock: &[u8]) -> bool {
        stamp_valid(stamp, required_value, workblock)
    }
    #[inline]
    pub fn generate_stamp(material: &[u8], stamp_cost: u32, expand_rounds: u32) -> (Option<Vec<u8>>, u32) {
        generate_stamp(material, stamp_cost, expand_rounds)
    }
    #[inline]
    pub fn is_legacy_stamp(material: &[u8], stamp: &[u8], required_value: u32, expand_rounds: u32) -> bool {
        is_legacy_stamp(material, stamp, required_value, expand_rounds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors produced by the reference implementation:
    //   from LXMF import LXStamper
    //   sha256(LXStamper.stamp_workblock(b"rfed-stamp-parity-fixture", expand_rounds=R))
    // If these fail, this crate no longer speaks the same protocol as Python.
    const FIXTURE: &[u8] = b"rfed-stamp-parity-fixture";

    fn sha256_hex(data: &[u8]) -> String {
        full_hash(data).iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn workblock_matches_the_python_reference() {
        let cases: [(u32, usize, &str); 4] = [
            (16,   4096,   "f457e0fe15566fbac513cc02951f5c6fd54adf05b9c368ec63d0855ec1463ebd"),
            (20,   5120,   "cc4db26188fac8b0688ecbdde4c02539e0a14781bc59b9b09294e11f9e48c2ed"),
            (25,   6400,   "9ae5f5d89f3b9c0744cf21816b9fccfefd2d7455527c2d65d3236e89fe76fbd0"),
            // Past 127 rounds the msgpack salt encoding widens; 1000 covers the
            // 1-, 2- and 3-byte forms and is the propagation-node round count.
            (1000, 256000, "6b6f830526fcd3b786513d79b40556d180a5b8b727facd4b1eb0d8425f5ee913"),
        ];

        for (rounds, len, digest) in cases {
            let wb = LXStamper::stamp_workblock(FIXTURE, rounds);
            assert_eq!(wb.len(), len, "workblock length at {rounds} rounds");
            assert_eq!(sha256_hex(&wb), digest, "workblock bytes at {rounds} rounds");
        }
    }

    #[test]
    fn accepts_a_stamp_minted_by_python() {
        // os.urandom stamp mined against stamp_workblock(FIXTURE, 16) at cost 8.
        let stamp = [
            0x5e, 0xb6, 0x46, 0x3a, 0x9f, 0xf6, 0x88, 0x15, 0xe9, 0x97, 0x7d, 0x23,
            0x3a, 0x25, 0x08, 0x0c, 0xc2, 0x25, 0x7a, 0xd8, 0x21, 0xda, 0xd2, 0x98,
            0x17, 0xc5, 0x7b, 0x17, 0x13, 0xd6, 0x07, 0xea,
        ];
        let workblock = LXStamper::stamp_workblock(FIXTURE, 16);
        assert_eq!(LXStamper::stamp_value(&workblock, &stamp), 8);
        assert!(LXStamper::stamp_valid(&stamp, 8, &workblock));
        assert!(!LXStamper::stamp_valid(&stamp, 9, &workblock));
    }

    #[test]
    fn generated_stamps_validate() {
        let (stamp, value) = LXStamper::generate_stamp(FIXTURE, 8, 16);
        let stamp = stamp.expect("generation must succeed at cost 8");
        let workblock = LXStamper::stamp_workblock(FIXTURE, 16);
        assert_eq!(stamp.len(), LXStamper::STAMP_SIZE);
        assert!(value >= 8);
        assert!(LXStamper::stamp_valid(&stamp, 8, &workblock));
    }

    /// 262,000 tries on average over a propagation node's 256 KB workblock.
    /// Hashing it again for each would take this test minutes.
    #[test]
    fn a_try_does_not_hash_the_workblock_again() {
        let material = b"an upload's transient id";
        let (stamp, value) = generate_stamp(material, 18, WORKBLOCK_EXPAND_ROUNDS_PN);
        assert!(value >= 18);
        assert!(stamp_valid(&stamp.unwrap(), 18, &stamp_workblock(material, WORKBLOCK_EXPAND_ROUNDS_PN)));
        assert!(!ACTIVE_JOBS.lock().unwrap().contains_key(material.as_slice()));
    }

    #[test]
    fn a_cancelled_search_ends_without_a_stamp() {
        let running = || ACTIVE_JOBS.lock().unwrap().contains_key(b"cancelled".as_slice());
        let search = std::thread::spawn(|| generate_stamp(b"cancelled", 90, 16));
        while !running() {
            std::thread::yield_now();
        }
        cancel_work(b"cancelled");
        assert_eq!(search.join().unwrap(), (None, 0));
        assert!(!running());
    }

    #[test]
    fn a_peering_key_is_taken_in_both_of_lxmfs_forms() {
        // LXMF 1.3.2: LXStamper.generate_stamp(FIXTURE, 10, expand_rounds=WORKBLOCK_EXPAND_ROUNDS_PEERING),
        // worth 18.47 there and 5.64 over 1.1's 25 rounds.
        let newer = [
            0xfe, 0x84, 0xc3, 0x98, 0x0f, 0x45, 0x2c, 0x77, 0xa0, 0x41, 0x3f, 0x23,
            0xf4, 0x64, 0x0b, 0x30, 0x83, 0xde, 0x1b, 0xe7, 0x77, 0x29, 0x83, 0x25,
            0xb1, 0xc0, 0xa0, 0xe5, 0x17, 0x7a, 0xb2, 0xe3,
        ];
        assert!(validate_peering_key(FIXTURE, &newer, 18));
        assert!(!validate_peering_key(FIXTURE, &newer, 19));

        let older = generate_stamp(FIXTURE, 10, WORKBLOCK_EXPAND_ROUNDS_PEERING).0.expect("generated");
        assert!(validate_peering_key(FIXTURE, &older, 10));
        assert!(!validate_peering_key(b"another peering", &older, 10));
    }

    #[test]
    fn a_stamp_for_other_material_is_rejected() {
        let stamp = LXStamper::generate_stamp(b"material-a", 8, 16).0.expect("generated");
        let other = LXStamper::stamp_workblock(b"material-b", 16);
        assert!(!LXStamper::stamp_valid(&stamp, 8, &other));
    }

    #[test]
    fn wrong_length_stamps_are_rejected() {
        let workblock = LXStamper::stamp_workblock(FIXTURE, 16);
        assert!(!LXStamper::stamp_valid(&vec![0u8; LXStamper::STAMP_SIZE - 1], 1, &workblock));
        assert!(!LXStamper::stamp_valid(&vec![0u8; LXStamper::STAMP_SIZE + 1], 1, &workblock));
    }

    #[test]
    fn the_legacy_scheme_is_detectable_and_not_accepted() {
        // A stamp mined the old way must fail the standard check, and be
        // reported as legacy so operators see why.
        let cost = 8;
        let legacy_wb = legacy_stamp_workblock(FIXTURE, 16);
        let mut stamp = vec![0u8; LXStamper::STAMP_SIZE];
        let mut n = 0u64;
        loop {
            stamp[..8].copy_from_slice(&n.to_le_bytes());
            if LXStamper::stamp_value(&legacy_wb, &stamp) >= cost { break; }
            n += 1;
        }

        let standard_wb = LXStamper::stamp_workblock(FIXTURE, 16);
        assert!(!LXStamper::stamp_valid(&stamp, cost, &standard_wb),
            "a legacy stamp must not pass the standard check");
        assert!(LXStamper::is_legacy_stamp(FIXTURE, &stamp, cost, 16),
            "a legacy stamp must be recognisable for the transition warning");

        let good = LXStamper::generate_stamp(FIXTURE, cost, 16).0.expect("generated");
        assert!(!LXStamper::is_legacy_stamp(FIXTURE, &good, cost, 16),
            "a standard stamp must not be misreported as legacy");
    }
}
