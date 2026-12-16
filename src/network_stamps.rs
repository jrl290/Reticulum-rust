// Reticulum License
//
// Copyright (c) 2016-2026 Mark Qvist
// Copyright (c) 2026 James LaFarge (the Rust port and its additions)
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

//! Network stamps: the proof of work Reticulum 1.6 asks of announces, path
//! requests and link requests. A port of the parts of Mark Qvist's RNS 1.6.2
//! that make and read them (Stamps.py, Destination.py, Identity.py,
//! Transport.py, Link.py).
//!
//! An RNS 1.6.2 node on its defaults drops an announce or a path request that
//! has no stamp, and refuses a link request that has none. Here all three are
//! made. What arrives without one is taken as before: nothing is refused.
//!
//! RNS 1.5 reads stamped traffic as it reads any other. The stamp is 18 bytes
//! at the end of an announce's app data and 16 at the end of a path request. A
//! link request does not grow: its X25519 public key is the stamp.
//!
//! Nothing is stamped until the host says so ([`set_stamping`]). The apps from
//! before Android 0.2.0 and iOS 2.0 reject a stamped announce from their RFed
//! node, so the old node, which they use, makes none.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, thread};

use once_cell::sync::Lazy;
use rand::rngs::OsRng;
use rand::RngCore;
use rmpv::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey};

use crate::identity::Identity;
use crate::transport::Transport;
use crate::{hexrep, log, LOG_DEBUG, LOG_NOTICE, LOG_WARNING};

const STAMP_LEN: usize = 14;
/// First byte of an extension: no msgpack value starts with it.
const EXTENSION_MARKER: u8 = 0xC1;
/// Marker, flags, stamp, and the link cost the announced address asks.
pub const ANNOUNCE_EXTENSION_LEN: usize = 18;
/// Marker, flags, stamp.
pub const REQUEST_EXTENSION_LEN: usize = 16;

// Costs are in 1/256 of a bit, as an announce writes them.
/// 23.5: what RNS 1.6.2 asks of an announce.
const ANNOUNCE_COST: u16 = 6016;
/// 25: what it makes its own announces worth.
const ANNOUNCE_VALUE: u16 = 6400;
/// 15.8: what it makes a path request worth.
pub(crate) const PATH_REQUEST_VALUE: u16 = 4045;
/// 12.5: the link cost it takes a destination to ask that has named none.
const LINK_COST: u16 = 3200;
/// 100: an announce that names a higher link cost is in a format RNS 1.6.2
/// does not know.
const COST_CAP: u16 = 25600;
/// How long RNS 1.6.2 looks for a link request's key before it gives up.
const LINK_KEY_TIMEOUT: Duration = Duration::from_secs(15);

const STAMP_FILE_VERSION: u64 = 1;

/// What this process stamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Stamping {
    /// Nothing.
    Off = 0,
    /// Path and link requests, and the announces of an address whose stamp is
    /// in storage. None is made for an address without one: that takes
    /// seconds of work, which the iOS notification extension does not have.
    KeptAnnounces = 1,
    /// Announces, path requests and link requests.
    All = 2,
}

static STAMPING: AtomicU8 = AtomicU8::new(Stamping::Off as u8);

/// Says what this process stamps. Call it before the stack starts.
pub fn set_stamping(stamping: Stamping) {
    STAMPING.store(stamping as u8, Ordering::Relaxed);
}

pub fn stamping() -> Stamping {
    match STAMPING.load(Ordering::Relaxed) {
        2 => Stamping::All,
        1 => Stamping::KeptAnnounces,
        _ => Stamping::Off,
    }
}

// ── The work ────────────────────────────────────────────────────────────────

/// The largest SHA-256 that a stamp of `cost` may give, big-endian.
fn target(cost: u16) -> [u8; 32] {
    if cost == 0 {
        return [0xFF; 32];
    }
    // 2^(256 - cost), from its whole and fractional exponent. COST_CAP keeps
    // the shift at 122 or more.
    let scaled = 256 * 256 - cost.min(COST_CAP) as usize;
    let shift = scaled / 256 - 33;
    let value = (MANTISSA[scaled % 256] as u128) << (shift % 8);
    let lowest = 31 - shift / 8;
    let mut target = [0u8; 32];
    for (i, byte) in value.to_le_bytes().iter().enumerate().take_while(|(i, _)| *i <= lowest) {
        target[lowest - i] = *byte;
    }
    target
}

pub(crate) fn is_worth(material: &[u8], stamp: &[u8], cost: u16) -> bool {
    Sha256::new().chain_update(material).chain_update(stamp).finalize()[..] <= target(cost)[..]
}

/// Runs `look` on `threads` threads until one returns something, and then sets
/// `stop` for the others. `look` is given `stop`, and ends when it reads true.
fn first_found<T: Send>(threads: usize, stop: &AtomicBool, look: impl Fn(&AtomicBool) -> Option<T> + Sync) -> Option<T> {
    if threads <= 1 {
        return look(stop);
    }
    let found = Mutex::new(None);
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                if let Some(result) = look(stop) {
                    stop.store(true, Ordering::Relaxed);
                    *found.lock().unwrap() = Some(result);
                }
            });
        }
    });
    found.into_inner().unwrap()
}

fn cores() -> usize {
    thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
}

/// The threads of a search that may take seconds: half the cores, since an
/// app's screen needs the others.
pub(crate) fn half_the_cores() -> usize {
    (cores() / 2).max(1)
}

/// A stamp that makes `material` worth `cost`. Takes 2^cost tries on average.
/// `material` is hashed once, so a try costs the same for any length of it.
/// None when the caller sets `stop` before one is found.
pub(crate) fn search<const LEN: usize>(material: &[u8], cost: u16, threads: usize, stop: &AtomicBool) -> Option<[u8; LEN]> {
    let start = Sha256::new().chain_update(material);
    let target = target(cost);
    first_found(threads, stop, |stop| {
        let mut stamp = [0u8; LEN];
        OsRng.fill_bytes(&mut stamp);
        let mut count = u64::from_le_bytes(stamp[..8].try_into().unwrap());
        while !stop.load(Ordering::Relaxed) {
            for _ in 0..1024 {
                count = count.wrapping_add(1);
                stamp[..8].copy_from_slice(&count.to_le_bytes());
                if start.clone().chain_update(stamp).finalize()[..] <= target[..] {
                    return Some(stamp);
                }
            }
        }
        None
    })
}

fn find_stamp(material: &[u8], cost: u16, threads: usize) -> [u8; STAMP_LEN] {
    search(material, cost, threads, &AtomicBool::new(false)).expect("nothing stops this search")
}

// ── Announces ───────────────────────────────────────────────────────────────

/// What an address's stamp is made over. It names no time and no app data, so
/// one stamp serves every announce the address ever sends.
fn announce_material(destination_hash: &[u8], public_key: &[u8], name_hash: &[u8]) -> Vec<u8> {
    [destination_hash, public_key, name_hash].concat()
}

struct Wanted {
    destination_hash: Vec<u8>,
    material: Vec<u8>,
    value: u16,
    then: Vec<Box<dyn FnOnce() + Send>>,
}

#[derive(Default)]
struct Announces {
    /// Destination hash to stamp.
    stamps: HashMap<Vec<u8>, [u8; STAMP_LEN]>,
    /// The addresses to make a stamp for, the first of them now. While there
    /// is one, a thread is at it ([`make_wanted_stamps`]).
    wanted: VecDeque<Wanted>,
}

static ANNOUNCES: Lazy<Mutex<Announces>> = Lazy::new(|| Mutex::new(Announces::default()));

impl Announces {
    /// The address's stamp, from memory or storage.
    fn stamp(&mut self, destination_hash: &[u8], material: &[u8]) -> Option<[u8; STAMP_LEN]> {
        if let Some(stamp) = self.stamps.get(destination_hash) {
            return Some(*stamp);
        }
        let stamp = read_stamp_file(&stamp_file(destination_hash), material)?;
        self.stamps.insert(destination_hash.to_vec(), stamp);
        Some(stamp)
    }

    /// Has a stamp worth `value` made for the address, after those already
    /// wanted, and `then` run once it is.
    fn want(&mut self, destination_hash: &[u8], material: Vec<u8>, value: u16, then: Option<Box<dyn FnOnce() + Send>>) {
        if let Some(wanted) = self.wanted.iter_mut().find(|w| w.destination_hash == destination_hash) {
            wanted.then.extend(then);
            return;
        }
        self.wanted.push_back(Wanted {
            destination_hash: destination_hash.to_vec(),
            material,
            value,
            then: then.into_iter().collect(),
        });
        if self.wanted.len() == 1 {
            let maker = thread::Builder::new().name("announce-stamps".to_string()).spawn(make_wanted_stamps);
            if let Err(e) = maker {
                self.wanted.clear();
                log(format!("No announce stamp is being made: {e}"), LOG_WARNING, false, false);
            }
        }
    }

    /// The address to make a stamp for now, what it is made over and what it
    /// is to be worth.
    fn first_wanted(&self) -> Option<(Vec<u8>, Vec<u8>, u16)> {
        self.wanted.front().map(|w| (w.destination_hash.clone(), w.material.clone(), w.value))
    }

    /// Takes the first address off the list and gives the next. Both under one
    /// lock: an address wanted between the two would find the list empty and
    /// start a second thread.
    fn next_wanted(&mut self) -> Option<(Vec<u8>, Vec<u8>, u16)> {
        self.wanted.pop_front();
        self.first_wanted()
    }
}

/// The 18 bytes that end the app data of an address's announce, inside what
/// the announce signs: the address's stamp, and the link cost it asks, which
/// is none. None while the address has no stamp. Then one is being made, if
/// this process makes them, and Transport announces a published address again
/// when it is done ([`Transport::announce_stamp_made`]).
pub fn announce_extension(
    destination_hash: &[u8],
    public_key: &[u8],
    name_hash: &[u8],
) -> Option<[u8; ANNOUNCE_EXTENSION_LEN]> {
    let stamping = stamping();
    if stamping == Stamping::Off {
        return None;
    }
    let material = announce_material(destination_hash, public_key, name_hash);
    let mut announces = ANNOUNCES.lock().unwrap();
    let Some(stamp) = announces.stamp(destination_hash, &material) else {
        if stamping == Stamping::All {
            announces.want(destination_hash, material, ANNOUNCE_VALUE, None);
        }
        return None;
    };
    let mut extension = [0u8; ANNOUNCE_EXTENSION_LEN];
    extension[0] = EXTENSION_MARKER;
    extension[2..2 + STAMP_LEN].copy_from_slice(&stamp);
    Some(extension)
}

/// Whether an announce, or its data, ends in a network stamp. It looks at the
/// marker only, so it is for what this process has made itself.
pub(crate) fn ends_in_stamp(announce: &[u8]) -> bool {
    announce.len().checked_sub(ANNOUNCE_EXTENSION_LEN).is_some_and(|at| announce[at..at + 2] == [EXTENSION_MARKER, 0])
}

/// Runs `then` once the address has its stamp: now, on this thread, if it has
/// one or will get none, else on the thread that makes it. For an announce
/// that should go out once and stamped, such as one over LoRa.
pub fn after_announce_stamp(
    destination_hash: &[u8],
    public_key: &[u8],
    name_hash: &[u8],
    then: impl FnOnce() + Send + 'static,
) {
    if stamping() == Stamping::All {
        let material = announce_material(destination_hash, public_key, name_hash);
        let mut announces = ANNOUNCES.lock().unwrap();
        if announces.stamp(destination_hash, &material).is_none() {
            announces.want(destination_hash, material, ANNOUNCE_VALUE, Some(Box::new(then)));
            return;
        }
    }
    then();
}

fn make_wanted_stamps() {
    let mut next = ANNOUNCES.lock().unwrap().first_wanted();
    while let Some((destination_hash, material, value)) = next {
        let started = Instant::now();
        let stamp = find_stamp(&material, value, half_the_cores());
        if let Err(e) = write_stamp_file(&stamp_file(&destination_hash), &stamp, value) {
            log(
                format!("The announce stamp of {} is not kept, and is made again at the next start: {e}", hexrep(&destination_hash, false)),
                LOG_WARNING,
                false,
                false,
            );
        }
        let then = {
            let mut announces = ANNOUNCES.lock().unwrap();
            announces.stamps.insert(destination_hash.clone(), stamp);
            announces.wanted.front_mut().map(|w| std::mem::take(&mut w.then)).unwrap_or_default()
        };
        log(
            format!("Announce stamp of {} made in {:.1} s", hexrep(&destination_hash, false), started.elapsed().as_secs_f64()),
            LOG_NOTICE,
            false,
            false,
        );
        for then in then {
            then();
        }
        if Transport::is_published(&destination_hash) {
            // It was announced without the stamp already. Reticulum takes an
            // announce in only when its time, in whole seconds, is later than
            // the last one's, so the next one waits for that.
            thread::sleep(Duration::from_secs(2));
            Transport::announce_stamp_made(&destination_hash);
        }
        next = ANNOUNCES.lock().unwrap().next_wanted();
    }
}

/// Where RNS 1.6.2 keeps an address's stamp, and in its format.
fn stamp_file(destination_hash: &[u8]) -> PathBuf {
    crate::reticulum::storage_path().join("stamps").join(format!("{}.dstamp", hexrep(destination_hash, false)))
}

/// The stamp in `file`, if it is one for `material` and still worth enough.
fn read_stamp_file(file: &Path, material: &[u8]) -> Option<[u8; STAMP_LEN]> {
    let bytes = fs::read(file).ok()?;
    let entry = rmpv::decode::read_value(&mut &bytes[..]).ok()?;
    let field = |name: &str| entry.as_map()?.iter().find(|(key, _)| key.as_str() == Some(name)).map(|(_, value)| value);
    if field("v")?.as_u64()? != STAMP_FILE_VERSION {
        return None;
    }
    let stamp: [u8; STAMP_LEN] = field("stamp")?.as_slice()?.try_into().ok()?;
    is_worth(material, &stamp, ANNOUNCE_COST).then_some(stamp)
}

fn write_stamp_file(file: &Path, stamp: &[u8; STAMP_LEN], value: u16) -> Result<(), String> {
    let generated = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
    let entry = Value::Map(vec![
        ("v".into(), STAMP_FILE_VERSION.into()),
        ("stamp".into(), Value::Binary(stamp.to_vec())),
        ("value".into(), Value::F64(f64::from(value) / 256.0)),
        ("generated".into(), Value::F64(generated)),
    ]);
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, &entry).map_err(|e| e.to_string())?;
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    }
    // Written beside and renamed, so a process killed here leaves no half file.
    let part = file.with_extension(format!("{}.tmp", std::process::id()));
    fs::write(&part, bytes).map_err(|e| e.to_string())?;
    fs::rename(&part, file).map_err(|e| e.to_string())
}

/// A received announce's app data without the stamp at its end, and the link
/// cost the announce names beside the stamp. Without a stamp worth what RNS
/// 1.6.2 asks, all of it is app data and no cost is named.
pub fn split_announce_app_data<'a>(
    destination_hash: &[u8],
    public_key: &[u8],
    name_hash: &[u8],
    app_data: &'a [u8],
) -> (&'a [u8], Option<u16>) {
    let Some(at) = app_data.len().checked_sub(ANNOUNCE_EXTENSION_LEN) else { return (app_data, None) };
    let extension = &app_data[at..];
    // The fraction comes first. The top bit of the last byte, which would put
    // the cost above the cap, is reserved for formats RNS has yet to define.
    let link_cost = u16::from_be_bytes([extension[17], extension[16]]);
    if extension[0] != EXTENSION_MARKER || link_cost > COST_CAP {
        return (app_data, None);
    }
    let material = announce_material(destination_hash, public_key, name_hash);
    if !is_worth(&material, &extension[2..2 + STAMP_LEN], ANNOUNCE_COST) {
        return (app_data, None);
    }
    (&app_data[..at], Some(link_cost))
}

// ── Path requests ───────────────────────────────────────────────────────────

/// The 16 bytes that end a path request for `destination_hash` with `tag`, or
/// None while this process stamps nothing. Takes some milliseconds.
pub fn path_request_extension(destination_hash: &[u8], tag: &[u8]) -> Option<[u8; REQUEST_EXTENSION_LEN]> {
    if stamping() == Stamping::Off {
        return None;
    }
    let mut extension = [0u8; REQUEST_EXTENSION_LEN];
    extension[0] = EXTENSION_MARKER;
    extension[2..].copy_from_slice(&find_stamp(&[destination_hash, tag].concat(), PATH_REQUEST_VALUE, 1));
    Some(extension)
}

/// Whether the 16 bytes at the end of a path request hold a stamp. RNS 1.6
/// puts 0xFF and zeros there when it passes on a request that came without one.
pub(crate) fn is_request_stamp(extension: &[u8; REQUEST_EXTENSION_LEN]) -> bool {
    extension[..2] == [EXTENSION_MARKER, 0]
}

// ── Link requests ───────────────────────────────────────────────────────────

/// The two key pairs of a link request.
#[derive(Clone)]
pub struct LinkKeys {
    pub x25519_private: [u8; 32],
    pub x25519_public: [u8; 32],
    pub ed25519_private: [u8; 32],
    pub ed25519_public: [u8; 32],
}

/// New keys for a link request to `destination_hash`, their X25519 key worth
/// the link cost its last stamped announce named, or RNS's default if none
/// did, as RNS 1.6.2 has it. Takes tens of milliseconds at that default, on
/// every core. An error when no such key is found within [`LINK_KEY_TIMEOUT`].
pub fn link_keys(destination_hash: &[u8]) -> Result<LinkKeys, String> {
    let cost = match stamping() {
        Stamping::Off => 0,
        _ => Identity::recall_link_cost(destination_hash).unwrap_or(LINK_COST),
    };
    link_keys_worth(destination_hash, cost, LINK_KEY_TIMEOUT)
}

fn link_keys_worth(destination_hash: &[u8], cost: u16, timeout: Duration) -> Result<LinkKeys, String> {
    let signing = Identity::new(true);
    let half = |key: Vec<u8>| <[u8; 32]>::try_from(key.get(32..).unwrap_or_default()).map_err(|_| "a signing key is 32 bytes".to_string());
    let (ed25519_private, ed25519_public) = (half(signing.get_private_key()?)?, half(signing.get_public_key()?)?);

    let start = Sha256::new().chain_update(destination_hash).chain_update(ed25519_public);
    let target = target(cost);
    let started = Instant::now();
    let found = first_found(if cost == 0 { 1 } else { cores() }, &AtomicBool::new(false), |stop| {
        while !stop.load(Ordering::Relaxed) {
            let mut private = [0u8; 32];
            OsRng.fill_bytes(&mut private);
            let public = *X25519PublicKey::from(&X25519PrivateKey::from(private)).as_bytes();
            if start.clone().chain_update(public).finalize()[..] <= target[..] {
                return Some((private, public));
            }
            if started.elapsed() > timeout {
                return None;
            }
        }
        None
    });
    let (x25519_private, x25519_public) = found.ok_or_else(|| {
        format!("no key worth the link cost {} was found in {} s", f64::from(cost) / 256.0, timeout.as_secs())
    })?;
    if cost > 0 {
        log(
            format!("Link key for {} worth {} found in {} ms", hexrep(destination_hash, false), f64::from(cost) / 256.0, started.elapsed().as_millis()),
            LOG_DEBUG,
            false,
            false,
        );
    }
    Ok(LinkKeys { x25519_private, x25519_public, ed25519_private, ed25519_public })
}

/// 2^(33 + f/256), rounded down, for f from 0 to 255: RNS's own table, which
/// says not to compute it, so that every implementation draws the line of a
/// fractional cost at the same hash.
#[rustfmt::skip]
const MANTISSA: [u64; 256] = [
    0x200000000, 0x201635f4b, 0x202c7b53f, 0x2042d0287, 0x2059347ce, 0x206fa85c2, 0x20862bd0d, 0x209cbee5e,
    0x20b361a62, 0x20ca141c7, 0x20e0d653b, 0x20f7a856e, 0x210e8a30e, 0x21257becc, 0x213c7d958, 0x21538f363,
    0x216ab0d9f, 0x2181e28bc, 0x21992456e, 0x21b076467, 0x21c7d865a, 0x21df4abfb, 0x21f6cd5ff, 0x220e6051a,
    0x222603a02, 0x223db756b, 0x22557b80d, 0x226d5029e, 0x2285355d5, 0x229d2b269, 0x22b531914, 0x22cd48a8e,
    0x22e57078f, 0x22fda90d2, 0x2315f2711, 0x232e4cb06, 0x2346b7d6d, 0x235f33f02, 0x2377c1080, 0x23905f2a5,
    0x23a90e62d, 0x23c1cebd6, 0x23daa045f, 0x23f383087, 0x240c7710c, 0x24257c6af, 0x243e9322f, 0x2457bb44f,
    0x2470f4dce, 0x248a3ff70, 0x24a39c9f6, 0x24bd0ae23, 0x24d68acbc, 0x24f01c683, 0x2509bfc3e, 0x252374eb2,
    0x253d3bea3, 0x255714cda, 0x2570ffa1b, 0x258afc72e, 0x25a50b4dc, 0x25bf2c3ec, 0x25d95f527, 0x25f3a4957,
    0x260dfc146, 0x262865dbd, 0x2642e1f89, 0x265d70775, 0x26781164c, 0x2692c4cdc, 0x26ad8abf2, 0x26c86345b,
    0x26e34e6e7, 0x26fe4c463, 0x27195cda0, 0x27348036e, 0x274fb669c, 0x276aff7fd, 0x27865b862, 0x27a1ca89d,
    0x27bd4c982, 0x27d8e1be3, 0x27f48a095, 0x28104586c, 0x282c1443e, 0x2847f64e1, 0x2863ebb2a, 0x287ff47f0,
    0x289c10c0c, 0x28b840854, 0x28d483da3, 0x28f0dacd1, 0x290d456b8, 0x2929c3c32, 0x294655e1a, 0x2962fbd4d,
    0x297fb5aa6, 0x299c83702, 0x29b96533f, 0x29d65b03b, 0x29f364ed3, 0x2a1082fe8, 0x2a2db5459, 0x2a4afbd07,
    0x2a6856ad3, 0x2a85c5e9e, 0x2aa34994b, 0x2ac0e1bbd, 0x2ade8e6d6, 0x2afc4fb7c, 0x2b1a25a92, 0x2b38104ff,
    0x2b560fba9, 0x2b7423f75, 0x2b924d14b, 0x2bb08b213, 0x2bcede2b5, 0x2bed4641b, 0x2c0bc372e, 0x2c2a55cd9,
    0x2c48fd607, 0x2c67ba3a3, 0x2c868c699, 0x2ca573fd7, 0x2cc47104a, 0x2ce3838e1, 0x2d02aba89, 0x2d21e9633,
    0x2d413cccf, 0x2d60a5f4e, 0x2d8024ea1, 0x2d9fb9bba, 0x2dbf6478c, 0x2ddf2530b, 0x2dfefbf2a, 0x2e1ee8cde,
    0x2e3eebd1d, 0x2e5f050dd, 0x2e7f34914, 0x2e9f7a6ba, 0x2ebfd6ac8, 0x2ee049635, 0x2f00d29fb, 0x2f2172715,
    0x2f4228e7d, 0x2f62f612e, 0x2f83da026, 0x2fa4d4c5f, 0x2fc5e66d9, 0x2fe70f092, 0x30084ea87, 0x3029a55ba,
    0x304b13329, 0x306c983d7, 0x308e348c4, 0x30afe82f3, 0x30d1b3368, 0x30f395b26, 0x31158fb31, 0x3137a148f,
    0x3159ca845, 0x317c0b75a, 0x319e642d6, 0x31c0d4bc1, 0x31e35d322, 0x3205fda05, 0x3228b6172, 0x324b86a75,
    0x326e6f619, 0x32917056b, 0x32b489979, 0x32d7bb34e, 0x32fb053fb, 0x331e67c8f, 0x3341e2e19, 0x3365769aa,
    0x338923054, 0x33ace8329, 0x33d0c633c, 0x33f4bd1a0, 0x3418ccf6b, 0x343cf5db1, 0x346137d89, 0x348593008,
    0x34aa07647, 0x34ce9515e, 0x34f33c266, 0x3517fca78, 0x353cd6aaf, 0x3561ca426, 0x3586d77fa, 0x35abfe747,
    0x35d13f32b, 0x35f699cc4, 0x361c0e531, 0x36419cd93, 0x366745709, 0x368d082b6, 0x36b2e51bc, 0x36d8dc53e,
    0x36feede5f, 0x372519e44, 0x374b60614, 0x3771c16f3, 0x37983d209, 0x37bed387e, 0x37e584b7a, 0x380c50c28,
    0x383337bb0, 0x385a39b3f, 0x388156bff, 0x38a88ef1f, 0x38cfe25ca, 0x38f751131, 0x391edb280, 0x394680aea,
    0x396e41b9d, 0x39961e5cd, 0x39be16aab, 0x39e62ab6b, 0x3a0e5a940, 0x3a36a6561, 0x3a5f0e101, 0x3a8791d59,
    0x3ab031b9f, 0x3ad8edd0c, 0x3b01c62d9, 0x3b2abae3f, 0x3b53cc07b, 0x3b7cf9ac7, 0x3ba643e60, 0x3bcfaac83,
    0x3bf92e66f, 0x3c22ced63, 0x3c4c8c29e, 0x3c7666762, 0x3ca05dcf1, 0x3cca7248c, 0x3cf4a3f78, 0x3d1ef2ef9,
    0x3d495f454, 0x3d73e90cf, 0x3d9e905b1, 0x3dc955443, 0x3df437dcc, 0x3e1f38396, 0x3e4a566ed, 0x3e759291b,
    0x3ea0ecb6d, 0x3ecc64f31, 0x3ef7fb5b3, 0x3f23b0044, 0x3f4f83033, 0x3f7b746d2, 0x3fa784571, 0x3fd3b2d65,
];

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::transport::tests::TEST_GUARD;
    use std::sync::mpsc;

    /// An announce made by stock RNS 1.6.2, with a ratchet, the app data
    /// [`STOCK_APP_DATA`], a stamp worth 25.4 and its default link cost 12.5.
    pub(crate) const STOCK_ADDRESS: &str = "55725208a1ebf2d0dd94d5d5627581e0";
    pub(crate) const STOCK_ANNOUNCE: &str = concat!(
        "724093587a737f0714977b17498ff8a8e7e93cc2256817a588794cb6bad0892b28748fd3556294c99acefa8c8e2f33b6",
        "bbaae41a3250d138d319580940e82b2cee180e576ae94dfcc3e80341328d53006b21e31a8b78a8d586985c8e711542b2",
        "cab28919acc86767ad493bc3d86d172ce3375e4398c38a2a2595606bc4eae6d4c25e5d5829c0f831ef569a3008621731",
        "6804b95005fef27c05f121dd55d8a99e44c6f26d9fb3065a8d55fffc501c69cd43f0a10192c40341646108c100b5036e",
        "c97bb3a92311609f0d3938800c",
    );
    pub(crate) const STOCK_APP_DATA: &str = "92c40341646108";
    /// The file that instance kept the stamp in.
    const STOCK_STAMP_FILE: &str =
        "84a17601a57374616d70c40eb5036ec97bb3a92311609f0d3938a576616c7565cb40395c0000000000a967656e657261746564cb41dac878cce5885d";

    /// Sets what is stamped until it is dropped. Never `All` in a test: an
    /// announce of any other test would then set off minutes of work.
    pub(crate) struct StampingFor;

    impl StampingFor {
        pub(crate) fn kept_announces() -> Self {
            set_stamping(Stamping::KeptAnnounces);
            StampingFor
        }
    }

    impl Drop for StampingFor {
        fn drop(&mut self) {
            set_stamping(Stamping::Off);
        }
    }

    /// Gives an address a stamp without the work, for tests that do not weigh
    /// it.
    pub(crate) fn keep_stamp(destination_hash: &[u8], stamp: [u8; STAMP_LEN]) {
        ANNOUNCES.lock().unwrap().stamps.insert(destination_hash.to_vec(), stamp);
    }

    /// The stock announce as its address, public key, name hash and app data.
    fn stock_announce() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let data = bytes(STOCK_ANNOUNCE);
        let (key, rest) = data.split_at(64);
        // A name hash, a random hash, a ratchet and a signature.
        (bytes(STOCK_ADDRESS), key.to_vec(), rest[..10].to_vec(), rest[10 + 10 + 32 + 64..].to_vec())
    }

    fn stock_material() -> Vec<u8> {
        let (address, key, name_hash, _) = stock_announce();
        announce_material(&address, &key, &name_hash)
    }

    pub(crate) fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    /// RNS checks its table against this digest when it loads.
    #[test]
    fn the_table_is_rnss() {
        let written: Vec<String> = MANTISSA.iter().map(|v| v.to_string()).collect();
        let digest = Sha256::digest(written.join(",").as_bytes());
        assert_eq!(digest[..], bytes("55ba3ce1df224895b0dfdc102eb4359fc2f5a7efefee68df0cc90c8a8ac24f48")[..]);
    }

    /// `target_from_fp` of RNS 1.6.2.
    #[test]
    fn targets_are_rnss() {
        for (cost, expected) in [
            (0, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (1, "ff4ecb5940000000000000000000000000000000000000000000000000000000"),
            (128, "b504f333c0000000000000000000000000000000000000000000000000000000"),
            (256, "8000000000000000000000000000000000000000000000000000000000000000"),
            (LINK_COST, "000b504f333c0000000000000000000000000000000000000000000000000000"),
            (PATH_REQUEST_VALUE, "000125e857118000000000000000000000000000000000000000000000000000"),
            (ANNOUNCE_COST, "0000016a09e66780000000000000000000000000000000000000000000000000"),
            (ANNOUNCE_VALUE, "0000008000000000000000000000000000000000000000000000000000000000"),
            (9549, "00000000067e97a3400000000000000000000000000000000000000000000000"),
            (10240, "0000000001000000000000000000000000000000000000000000000000000000"),
            (25597, "0000000000000000000000001021681438000000000000000000000000000000"),
            (COST_CAP, "0000000000000000000000001000000000000000000000000000000000000000"),
        ] {
            assert_eq!(target(cost)[..], bytes(expected)[..], "cost {cost}");
        }
    }

    #[test]
    fn a_stock_announce_is_split_into_its_app_data_and_link_cost() {
        let (address, key, name_hash, app_data) = stock_announce();
        assert_eq!(split_announce_app_data(&address, &key, &name_hash, &app_data), (&bytes(STOCK_APP_DATA)[..], Some(LINK_COST)));

        // The stamp serves any app data and any link cost. 17.25 is written
        // 0x40 0x11.
        let mut alone = app_data[app_data.len() - ANNOUNCE_EXTENSION_LEN..].to_vec();
        alone[16..].copy_from_slice(&[0x40, 0x11]);
        assert_eq!(split_announce_app_data(&address, &key, &name_hash, &alone), (&[][..], Some(4416)));
    }

    #[test]
    fn what_is_not_the_addresss_stamp_stays_app_data() {
        let (address, key, name_hash, stamped) = stock_announce();
        let whole = |app_data: &[u8], address: &[u8], why: &str| {
            assert_eq!(split_announce_app_data(address, &key, &name_hash, app_data), (app_data, None), "{why}");
        };
        whole(&[], &address, "nothing");
        whole(&bytes(STOCK_APP_DATA), &address, "no stamp");
        whole(&stamped, &[7; 16], "another address's stamp");
        for (at, value, why) in [(18, 0, "no marker"), (16, 0, "another stamp"), (1, 101, "a cost above the cap"), (1, 0x8C, "the reserved bit")] {
            let mut changed = stamped.clone();
            let at = changed.len() - at;
            assert_ne!(changed[at], value);
            changed[at] = value;
            whole(&changed, &address, why);
        }
    }

    /// A path request's stamp and a link request's key, made by stock RNS
    /// 1.6.2 over the same bytes as here.
    #[test]
    fn stocks_request_stamps_are_worth_what_they_are_here() {
        let destination = bytes("000102030405060708090a0b0c0d0e0f");
        let tag = bytes("6465666768696a6b6c6d6e6f70717273");
        assert!(is_worth(&[&destination[..], &tag].concat(), &bytes("8dd82826c7d4ed2b095ca2f40463"), PATH_REQUEST_VALUE));

        let signing_public = bytes("c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7");
        let private: [u8; 32] = bytes("4013b872d21814eea39fac221cdb09cd75d39c5ad7baa1b1092a8b637d555140").try_into().unwrap();
        let public = X25519PublicKey::from(&X25519PrivateKey::from(private));
        assert_eq!(public.as_bytes()[..], bytes("b1b04aeee2692d0f8bdff76f4ff86127acd0fcd6125c9c11a97008eaccf3d547")[..]);
        assert!(is_worth(&[destination, signing_public].concat(), public.as_bytes(), LINK_COST));
    }

    #[test]
    fn a_stamp_is_found_on_one_thread_and_on_several() {
        for threads in [1, 4] {
            let (stamp, other) = (find_stamp(b"material", 2048, threads), find_stamp(b"material", 2048, threads));
            assert!(is_worth(b"material", &stamp, 2048));
            assert_ne!(stamp, other, "every search starts somewhere else");
        }
    }

    #[test]
    fn the_kept_stamp_file_is_stocks() {
        let folder = std::env::temp_dir().join(format!("rns-stamps-{}", std::process::id()));
        let file = folder.join("stamps").join("one.dstamp");
        let material = stock_material();
        assert_eq!(read_stamp_file(&file, &material), None, "no file");

        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, bytes(STOCK_STAMP_FILE)).unwrap();
        let stamp = read_stamp_file(&file, &material).expect("stock's file is read");
        assert_eq!(read_stamp_file(&file, b"another address"), None);

        fs::remove_dir_all(&folder).unwrap();
        write_stamp_file(&file, &stamp, 6492).unwrap();
        assert_eq!(read_stamp_file(&file, &material), Some(stamp));
        // The same bytes but for the time, which ends the file.
        let (written, stocks) = (fs::read(&file).unwrap(), bytes(STOCK_STAMP_FILE));
        assert_eq!(written.len(), stocks.len());
        assert_eq!(written[..written.len() - 8], stocks[..stocks.len() - 8]);
        assert_eq!(fs::read_dir(file.parent().unwrap()).unwrap().count(), 1, "nothing is left beside it");

        fs::write(&file, &written[..20]).unwrap();
        assert_eq!(read_stamp_file(&file, &material), None, "half a file");
        fs::remove_dir_all(&folder).ok();
    }

    #[test]
    fn link_keys_are_worth_the_cost_or_given_up() {
        let destination = [9u8; 16];
        for cost in [0, 1024] {
            let keys = link_keys_worth(&destination, cost, LINK_KEY_TIMEOUT).unwrap();
            assert_eq!(X25519PublicKey::from(&X25519PrivateKey::from(keys.x25519_private)).as_bytes(), &keys.x25519_public);
            assert!(is_worth(&[&destination[..], &keys.ed25519_public].concat(), &keys.x25519_public, cost));
        }
        assert!(link_keys_worth(&destination, COST_CAP, Duration::from_millis(50)).is_err());
    }

    #[test]
    fn nothing_is_stamped_until_the_host_says_so() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (address, key, name_hash, _) = stock_announce();
        assert_eq!(stamping(), Stamping::Off);
        assert_eq!(announce_extension(&address, &key, &name_hash), None);
        assert_eq!(path_request_extension(&address, &[1; 16]), None);
        let (told, hears) = mpsc::channel();
        after_announce_stamp(&address, &key, &name_hash, move || told.send(thread::current().id()).unwrap());
        assert_eq!(hears.try_recv(), Ok(thread::current().id()), "an announce waits for no stamp");
    }

    /// The notification extension's setting.
    #[test]
    fn a_kept_stamp_is_used_and_a_missing_one_not_made() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _stamping = StampingFor::kept_announces();
        let (address, key, name_hash, _) = stock_announce();
        let file = stamp_file(&address);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, bytes(STOCK_STAMP_FILE)).unwrap();
        let extension = announce_extension(&address, &key, &name_hash).expect("its stamp is in storage");
        fs::remove_file(&file).ok();
        let app_data = [b"name", &extension[..]].concat();
        assert_eq!(split_announce_app_data(&address, &key, &name_hash, &app_data), (&b"name"[..], Some(0)), "our links ask no stamp");

        assert_eq!(announce_extension(&[5; 16], &key, &name_hash), None);
        assert!(!ANNOUNCES.lock().unwrap().wanted.iter().any(|w| w.destination_hash == [5; 16]));
    }

    #[test]
    fn taking_an_address_off_the_list_gives_the_next() {
        let mut announces = Announces::default();
        for address in [1u8, 2] {
            let wanted = Wanted { destination_hash: vec![address], material: Vec::new(), value: 0, then: Vec::new() };
            announces.wanted.push_back(wanted);
        }
        assert_eq!(announces.first_wanted().map(|w| w.0), Some(vec![1]));
        assert_eq!(announces.next_wanted().map(|w| w.0), Some(vec![2]));
        assert_eq!(announces.next_wanted(), None);
    }

    #[test]
    fn a_wanted_stamp_is_made_once_kept_and_told() {
        let (address, material) = (crate::identity::Identity::get_random_hash(), b"its material".to_vec());
        let (told, hears) = mpsc::channel();
        {
            let mut announces = ANNOUNCES.lock().unwrap();
            for nth in [1, 2] {
                let told = told.clone();
                announces.want(&address, material.clone(), 2048, Some(Box::new(move || told.send(nth).unwrap())));
            }
            assert_eq!(announces.wanted.iter().filter(|w| w.destination_hash == address).count(), 1, "one search");
        }
        let hear = || hears.recv_timeout(Duration::from_secs(20));
        assert_eq!((hear(), hear()), (Ok(1), Ok(2)));
        let stamp = ANNOUNCES.lock().unwrap().stamps[&address];
        assert!(is_worth(&material, &stamp, 2048));
        let file = stamp_file(&address);
        assert!(fs::read(&file).unwrap().windows(STAMP_LEN).any(|w| w == stamp), "kept for the next start");
        fs::remove_file(&file).ok();
    }
}
