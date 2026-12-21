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

//! What went out of this process's own addresses on each connection, and what
//! the node at its other end makes of the next announce.
//!
//! An RNS 1.6 node counts the announces it takes of an address. One that comes
//! within an hour of the last counts against the address, a later one takes one
//! off, and past five the node takes none until an hour after the last it took.
//! An announce it refuses makes no path, so nobody behind that node reaches the
//! address until the next. The same count is kept here for each connection, and
//! an announce the node would refuse waits until the node has dropped its count,
//! up to five minutes after that hour, and takes six again. This is a port of
//! AnnounceRateTable in Mark Qvist's RNS 1.6.2 (Storage.py), with the defaults
//! of Interface.py. One without a network stamp counts for nothing: an RNS 1.6
//! node drops it. RNS 1.5.2 has the same limit for every announce and never drops
//! its count: an announce that comes an hour or more after the last takes one off.
//! Its nodes keep a path for a week, so the count kept here is that of RNS 1.6.
//!
//! RNS sends one announce on all of its interfaces. Nodes pass it on to each
//! other and know it when they hear it again, so it counts once. Separate
//! announces for each connection count as many times at every node as there are
//! connections. So the last announce made of an address is kept, and a
//! connection that comes up later carries that one.
//!
//! An RTNode at the other end of a Bluetooth link forgets the way here as soon
//! as the link ends, and takes no announce that it has heard before. So a link
//! that comes back gets a new one, up to three of the six within the hour where
//! there are other connections: a phone at the edge of its range loses the link
//! many times an hour, and a server that has forgotten it needs one as well.
//!
//! This is kept in storage, since a node goes on counting while an app is
//! closed and started again.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};

use crate::network_stamps::ends_in_stamp;
use crate::transport::{now, spawn_transport_task, LOST_CONNECTION_MEMORY_SECS, OWN_ANNOUNCE_SPACING_SECS};
use crate::{log, LOG_WARNING};

/// How long after the last an announce no longer counts against its address:
/// an hour (Interface.DEFAULT_AR_TARGET), and a minute more, since a node times
/// the arrival and not the sending.
pub const TARGET_SECS: f64 = 3600.0 + 60.0;

/// How many may count against it (Interface.DEFAULT_AR_GRACE).
const GRACE: u32 = 5;

/// How many may count against it at the other nodes when a Bluetooth link gets
/// another.
const LINK_GRACE: u32 = 2;

/// What the node at a connection's other end keeps of the addresses behind it
/// when it is lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Keeps {
    /// The paths to them: the nodes that hear a radio.
    Paths,
    /// The paths to them, for ten minutes: at a TCP connection.
    PathsForTenMinutes,
    /// Only that it has heard their announces: an RTNode at a Bluetooth link.
    Nothing,
}

/// A node drops a count an hour after the last announce it took
/// (Transport.RATE_TABLE_RETAIN). It looks through 1024 addresses every five
/// seconds, so through 60,000 in the five minutes more.
pub const COUNT_KEPT_SECS: f64 = 3600.0 + 5.0 * 60.0;

/// Where an announce's data starts in a packet with one address: after the
/// flags, the hops, the address and the context.
const DATA_AT: usize = 19;
/// Where its random hash is in that data: after the public key and the name
/// hash.
const RANDOM_HASH_AT: usize = 64 + 10;

/// An announce's random hash, which tells it from any other.
type Which = [u8; 10];

fn which(announce_data: &[u8]) -> Option<Which> {
    announce_data.get(RANDOM_HASH_AT..RANDOM_HASH_AT + 10)?.try_into().ok()
}

fn which_packet(packet: &[u8]) -> Option<Which> {
    packet.get(DATA_AT..).and_then(which)
}

/// An announce this process made, as its packet carries it.
#[derive(Serialize, Deserialize)]
struct Made {
    data: Vec<u8>,
    ratchet: bool,
    at: f64,
}

impl Made {
    /// The app data and network stamp at its end, after the random hash, the
    /// ratchet if there is one, and the signature.
    fn says(&self) -> Option<&[u8]> {
        self.data.get(RANDOM_HASH_AT + 10 + if self.ratchet { 32 } else { 0 } + 64..)
    }
}

/// What went out of an address on one connection, and what the node at its
/// other end makes of it.
#[derive(Default, Serialize, Deserialize)]
struct Connection {
    /// The last announce it carried, and when. None where the node has lost
    /// what it heard here.
    carried: Option<Which>,
    at: f64,
    /// Until when it was up. None while it is.
    up_until: Option<f64>,
    /// The last announce the node took, from here or from another node.
    node_has: Option<Which>,
    /// When it last heard one that it may have taken.
    heard_at: f64,
    /// How many count against the address.
    too_soon: u32,
    /// The node has heard the last announce and lost the way it came by.
    #[serde(default)]
    wants_new: bool,
}

impl Connection {
    /// It is up and carried `last`, and the node has that from it still.
    fn has(&self, last: &Made) -> bool {
        self.up_until.is_none() && self.carried.is_some() && self.carried == which(&last.data)
    }

    /// The node hears the announce `which`: AnnounceRateTable.check_and_update.
    ///
    /// Its own count can be lower than this one, where it didn't hear an
    /// announce that went out on another connection. So the next hour runs from
    /// now even where it would refuse this one by the count here.
    fn node_hears(&mut self, which: Which, now: f64) {
        let since = now - self.heard_at;
        self.too_soon = if since < TARGET_SECS {
            (self.too_soon + 1).min(GRACE + 1)
        } else if since < COUNT_KEPT_SECS {
            self.too_soon.saturating_sub(1)
        } else {
            0
        };
        self.heard_at = now;
        if self.too_soon <= GRACE {
            self.node_has = Some(which);
        }
    }

    /// How many count against the address `now`.
    fn count(&self, now: f64) -> u32 {
        if now - self.heard_at < COUNT_KEPT_SECS { self.too_soon } else { 0 }
    }

    /// Worth keeping: it is up, or the node may have a count still.
    fn is_kept(&self, now: f64) -> bool {
        self.up_until.is_none() || now - self.at.max(self.heard_at) < COUNT_KEPT_SECS
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Address {
    /// The last announce this process made of it.
    last: Option<Made>,
    /// The connections whose queue has that one.
    #[serde(skip)]
    waits_on: HashSet<String>,
    /// The last one that went out, and when it first did.
    out: Option<(Which, f64)>,
    on: HashMap<String, Connection>,
}

impl Address {
    /// The last announce, if it is not an hour old and a new one would say the
    /// same.
    fn last_that_says(&self, says: &[u8], ratchet: bool, now: f64) -> Option<&Made> {
        let fits = |last: &&Made| {
            (0.0..TARGET_SECS).contains(&(now - last.at)) && last.ratchet == ratchet && last.says() == Some(says)
        };
        self.last.as_ref().filter(fits)
    }

    /// Whether the nodes at the other connections take enough announces still
    /// for one that only the Bluetooth link `interface` needs.
    fn spares_one_for(&self, interface: &str, now: f64) -> bool {
        self.on.iter().all(|(name, connection)| name == interface || connection.count(now) <= LINK_GRACE)
    }

    /// Whether `announce`, or its data, is one without a stamp that follows one
    /// with it, for older programs (`Destination::answers_as_asked`). Nothing
    /// here changes by it: a connection that comes up is to carry the other.
    fn is_for_older(&self, announce: &[u8]) -> bool {
        !ends_in_stamp(announce) && self.last.as_ref().is_some_and(|last| ends_in_stamp(&last.data))
    }
}

#[derive(Default)]
pub(crate) struct OwnAnnounces {
    addresses: HashMap<Vec<u8>, Address>,
    /// Where this is kept, once the stack has started.
    file: Option<PathBuf>,
}

static OWN_ANNOUNCES: Lazy<Mutex<OwnAnnounces>> = Lazy::new(|| Mutex::new(OwnAnnounces::default()));
static WRITE_WAITS: AtomicBool = AtomicBool::new(false);

/// Taken with the transport's lock held or without it, and never the other way
/// round.
pub(crate) fn own_announces() -> MutexGuard<'static, OwnAnnounces> {
    OWN_ANNOUNCES.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl OwnAnnounces {
    // ── What to send ────────────────────────────────────────────────────────

    /// A new announce of `address` was made.
    pub(crate) fn made(&mut self, address: &[u8], data: &[u8], ratchet: bool, now: f64) {
        let entry = self.addresses.entry(address.to_vec()).or_default();
        if entry.is_for_older(data) {
            return;
        }
        entry.last = Some(Made { data: data.to_vec(), ratchet, at: now });
        entry.waits_on.clear();
    }

    /// When `interface` carried the last announce of `address`, if its node has
    /// that one still and a new one would say the same (`says`).
    pub(crate) fn carried_at(&self, address: &[u8], says: &[u8], ratchet: bool, interface: &str, now: f64) -> Option<f64> {
        let entry = self.addresses.get(address)?;
        let last = entry.last_that_says(says, ratchet, now)?;
        entry.on.get(interface).filter(|connection| connection.has(last)).map(|connection| connection.at)
    }

    /// The last announce of `address`, if `interface` is to carry it rather
    /// than a new one: its node doesn't have it, a new one would say the same
    /// (`says`), and another connection has it.
    ///
    /// With no other connection up, only a new one will do: nodes that heard
    /// the last one have it by a way that is gone, and don't take it again. Nor
    /// does an RTNode whose Bluetooth link was gone.
    pub(crate) fn to_repeat(&self, address: &[u8], says: &[u8], ratchet: bool, interface: &str, now: f64) -> Option<Vec<u8>> {
        let entry = self.addresses.get(address)?;
        let last = entry.last_that_says(says, ratchet, now)?;
        if entry.on.get(interface).is_some_and(|connection| connection.has(last) || connection.wants_new) {
            return None;
        }
        let is_around = !entry.waits_on.is_empty() || entry.on.values().any(|connection| connection.has(last));
        is_around.then(|| last.data.clone())
    }

    /// Whether the node behind `interface` has the last announce of `address`
    /// from it still.
    pub(crate) fn has_last(&self, address: &[u8], interface: &str) -> bool {
        self.addresses.get(address).is_some_and(|entry| match (&entry.last, entry.on.get(interface)) {
            (Some(last), Some(connection)) => connection.has(last),
            _ => false,
        })
    }

    // ── When it may go out ──────────────────────────────────────────────────

    /// When the node behind `interface` is to get the announce `packet` of
    /// `address`: a time gone by, or when it has dropped the count it has now.
    pub(crate) fn open_at(&self, address: &[u8], interface: &str, packet: &[u8]) -> f64 {
        if !ends_in_stamp(packet) {
            return 0.0;
        }
        match self.addresses.get(address).and_then(|entry| entry.on.get(interface)) {
            Some(connection) if connection.too_soon >= GRACE && connection.node_has != which_packet(packet) => {
                connection.heard_at + COUNT_KEPT_SECS
            }
            _ => 0.0,
        }
    }

    /// Whether `packet` of `address` has gone out on another interface just
    /// now. Its node passes it on, and a node that hears it from that one first
    /// keeps the longer way to us, so it waits for no turn.
    pub(crate) fn is_on_its_way(&self, address: &[u8], packet: &[u8], now: f64) -> bool {
        self.addresses.get(address).and_then(|entry| entry.out)
            .is_some_and(|(out, at)| Some(out) == which_packet(packet) && now - at < OWN_ANNOUNCE_SPACING_SECS)
    }

    // ── What happened ───────────────────────────────────────────────────────

    /// `interface` has the announce `packet` of `address` in its queue.
    pub(crate) fn waits(&mut self, address: &[u8], interface: &str, packet: &[u8]) {
        let Some(entry) = self.addresses.get_mut(address) else { return };
        if entry.last.as_ref().is_some_and(|last| which(&last.data) == which_packet(packet)) {
            entry.waits_on.insert(interface.to_string());
        }
    }

    /// `interface` has sent the announce `packet` of `address`.
    pub(crate) fn sent(&mut self, address: &[u8], interface: &str, packet: &[u8], now: f64) {
        let Some(which) = which_packet(packet) else { return };
        let entry = self.addresses.entry(address.to_vec()).or_default();
        if entry.out.map(|(out, _)| out) != Some(which) {
            entry.out = Some((which, now));
        }
        if entry.is_for_older(packet) {
            return;
        }
        entry.on.retain(|_, connection| connection.is_kept(now));
        entry.waits_on.remove(interface);
        entry.on.entry(interface.to_string()).or_default();
        let counts = ends_in_stamp(packet);
        if counts {
            // Nodes pass it on to each other, so each that doesn't have it may
            // hear it now.
            for connection in entry.on.values_mut().filter(|connection| connection.node_has != Some(which)) {
                connection.node_hears(which, now);
            }
        }
        let Some(connection) = entry.on.get_mut(interface) else { return };
        if counts {
            // Where no other node had passed it on, this one takes it only now.
            connection.heard_at = now;
        }
        connection.carried = Some(which);
        connection.at = now;
        connection.up_until = None;
        connection.wants_new = false;
        self.write_soon();
    }

    /// The connection `interface` is gone, and was up until `until` for certain.
    pub(crate) fn lost(&mut self, interface: &str, until: f64) {
        for connection in self.addresses.values_mut().filter_map(|entry| entry.on.get_mut(interface)) {
            connection.up_until.get_or_insert(until.max(connection.at));
        }
        self.write_soon();
    }

    /// The connection `interface` is back, and its node has kept `keeps`.
    /// Written at once: an app that is opened for a minute every few minutes is
    /// not to find that it was last up an hour ago.
    pub(crate) fn back(&mut self, interface: &str, keeps: Keeps, now: f64) {
        for entry in self.addresses.values_mut() {
            let spares_one = entry.spares_one_for(interface, now);
            let Some(connection) = entry.on.get_mut(interface) else { continue };
            let Some(until) = connection.up_until.take() else { continue };
            match keeps {
                Keeps::PathsForTenMinutes if now - until >= LOST_CONNECTION_MEMORY_SECS => {
                    connection.carried = None;
                    connection.node_has = None;
                }
                Keeps::Nothing => {
                    connection.wants_new = spares_one && entry.last.as_ref().is_some_and(|last| connection.has(last));
                    if connection.wants_new {
                        connection.carried = None;
                    }
                }
                _ => {}
            }
        }
        self.write_soon();
    }

    // ── Storage ─────────────────────────────────────────────────────────────

    /// Keeps this in `file` from now on, and takes what the last run left there.
    pub(crate) fn keep_in(&mut self, file: PathBuf) {
        // Nothing to take where the stack stopped and started again in this
        // process.
        if self.file.as_ref() != Some(&file) {
            self.addresses = fs::read(&file).ok().and_then(|kept| read(&kept)).unwrap_or_default();
            self.file = Some(file);
        }
    }

    /// Has it written on the transport's task thread, once for all that happens
    /// until then. An app that is closed while its connections are up leaves the
    /// time of the last write as the one they were up until.
    pub(crate) fn write_soon(&self) {
        if self.file.is_some() && !self.addresses.is_empty() && !WRITE_WAITS.swap(true, Ordering::AcqRel) {
            spawn_transport_task(write);
        }
    }

    fn written(&mut self, now: f64) -> Result<Vec<u8>, String> {
        self.addresses.retain(|_, entry| {
            entry.on.retain(|_, connection| connection.is_kept(now));
            !entry.on.is_empty() || entry.last.as_ref().is_some_and(|last| now - last.at < TARGET_SECS)
        });
        rmp_serde::to_vec_named(&(now, &self.addresses)).map_err(|e| e.to_string())
    }
}

fn read(kept: &[u8]) -> Option<HashMap<Vec<u8>, Address>> {
    let (written_at, mut addresses): (f64, HashMap<Vec<u8>, Address>) = rmp_serde::from_slice(kept).ok()?;
    for connection in addresses.values_mut().flat_map(|entry| entry.on.values_mut()) {
        connection.up_until.get_or_insert(written_at);
    }
    Some(addresses)
}

fn write() {
    WRITE_WAITS.store(false, Ordering::Release);
    let (file, kept) = {
        let mut own = own_announces();
        let Some(file) = own.file.clone() else { return };
        (file, own.written(now()))
    };
    // Written beside and renamed, so a process killed here leaves no half file.
    let part = file.with_extension(format!("{}.tmp", std::process::id()));
    let done = kept.and_then(|kept| fs::write(&part, kept).and_then(|_| fs::rename(&part, &file)).map_err(|e| e.to_string()));
    if let Err(e) = done {
        log(format!("What was announced is not kept for the next start: {e}"), LOG_WARNING, false, false);
    }
}

#[cfg(test)]
impl OwnAnnounces {
    /// As if `secs` had gone by.
    pub(crate) fn pass(&mut self, secs: f64) {
        for entry in self.addresses.values_mut() {
            entry.last.iter_mut().for_each(|last| last.at -= secs);
            entry.out.iter_mut().for_each(|(_, at)| *at -= secs);
            for connection in entry.on.values_mut() {
                connection.at -= secs;
                connection.heard_at -= secs;
                connection.up_until.iter_mut().for_each(|until| *until -= secs);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &[u8] = &[7; 16];
    /// App data and a network stamp.
    const SAYS: &[u8] = b"a name\xc1\x00..............\x00\x00";

    /// The data of the `n`th announce, and its packet.
    fn announce(n: u32) -> (Vec<u8>, Vec<u8>) {
        announce_that_says(n, SAYS)
    }

    fn announce_that_says(n: u32, says: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut data = vec![0; RANDOM_HASH_AT];
        data.extend_from_slice(&[0; 6]);
        data.extend_from_slice(&n.to_be_bytes());
        data.extend_from_slice(&[0; 64]);
        data.extend_from_slice(says);
        let packet = [&[0; DATA_AT][..], &data].concat();
        (data, packet)
    }

    /// AnnounceRateTable.check_and_update and cull of RNS 1.6.2 (Storage.py)
    /// for one address, with the defaults of Interface.py.
    #[derive(Default)]
    struct Node {
        count: Option<(f64, f64, i32)>, // _last, _blocked, _viol
        path: Option<Which>,
        /// Looks through its table this long after an hour.
        culls_after: f64,
    }

    impl Node {
        /// Whether the node refuses the announce `which`.
        fn refuses(&mut self, which: Which, now: f64) -> bool {
            if self.path == Some(which) {
                return false; // heard before: not looked at
            }
            if self.count.is_some_and(|(last, blocked, _)| last < now - 3600.0 - self.culls_after && blocked <= now) {
                self.count = None;
            }
            let Some((last, blocked, violations)) = self.count.as_mut() else {
                self.count = Some((now, 0.0, 0));
                self.path = Some(which);
                return false;
            };
            let refused = if now > *blocked {
                *violations = if now - *last < 3600.0 { *violations + 1 } else { (*violations - 1).max(0) };
                if *violations > 5 {
                    *blocked = *last + 3600.0;
                    true
                } else {
                    *last = now;
                    false
                }
            } else {
                true
            };
            if !refused {
                self.path = Some(which);
            }
            refused
        }
    }

    /// Numbers that are the same in every run.
    struct Dice(u64);
    impl Dice {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }

    /// Months of an app that is opened and closed as people do, with servers
    /// that are linked to each other and servers that are not: no server ever
    /// refuses what its connection carries, and no announce waits for longer
    /// than it keeps a count.
    #[test]
    fn no_node_refuses_an_announce() {
        for (seed, linked) in (0..40).flat_map(|seed| [(seed, true), (seed, false)]) {
            let names = ["a", "b", "c"];
            let mut dice = Dice(seed);
            let mut own = OwnAnnounces::default();
            let mut nodes = names.map(|_| Node { culls_after: dice.below(240) as f64, ..Node::default() });
            let mut now = 1_000_000.0;
            let mut made = 0;
            let mut waited: f64 = 0.0;
            let mut taken = 0;
            for _ in 0..1500 {
                // Away for a while, at times on one connection only.
                let gone = dice.below(5400) as f64 + 5.0;
                let lost: Vec<usize> = match dice.below(4) {
                    0 => vec![dice.below(3) as usize],
                    _ => vec![0, 1, 2],
                };
                lost.iter().for_each(|i| own.lost(names[*i], now));
                now += gone;
                if gone >= 600.0 {
                    lost.iter().for_each(|i| nodes[*i].path = None);
                }
                lost.iter().for_each(|i| own.back(names[*i], Keeps::PathsForTenMinutes, now));
                // What the sweep does.
                let lacking: Vec<usize> = (0..3).filter(|i| own.carried_at(ADDRESS, SAYS, false, names[*i], now).is_none()).collect();
                let Some(first) = lacking.first() else { continue };
                let (data, on) = match own.to_repeat(ADDRESS, SAYS, false, names[*first], now) {
                    Some(data) => (data, lacking),
                    None => {
                        made += 1;
                        let (data, _) = announce(made);
                        own.made(ADDRESS, &data, false, now);
                        (data, vec![0, 1, 2])
                    }
                };
                let packet = [&[0; DATA_AT][..], &data].concat();
                for i in on {
                    let open_at = own.open_at(ADDRESS, names[i], &packet);
                    if now < open_at {
                        waited = waited.max(open_at - now);
                        own.waits(ADDRESS, names[i], &packet);
                        continue;
                    }
                    own.sent(ADDRESS, names[i], &packet, now);
                    assert!(!nodes[i].refuses(which(&data).unwrap(), now), "seed {seed}, linked {linked}, at {now}");
                    taken += 1;
                    if linked {
                        // The others hear it from this one.
                        for other in (0..3).filter(|other| *other != i) {
                            nodes[other].refuses(which(&data).unwrap(), now);
                        }
                    }
                }
            }
            assert!(taken > 500, "seed {seed}: only {taken} went out");
            assert!(waited <= COUNT_KEPT_SECS, "seed {seed}: one waited {waited} s");
        }
    }

    /// One announce on three connections counts once, and one for each of them
    /// counted three times: a node took six, so the second round was refused.
    #[test]
    fn six_in_a_row_go_out_and_the_seventh_waits_until_they_are_forgotten() {
        let mut own = OwnAnnounces::default();
        let mut now = 1_000_000.0;
        for n in 0..6 {
            let (data, packet) = announce(n);
            own.made(ADDRESS, &data, false, now);
            for name in ["a", "b", "c"] {
                assert_eq!(own.open_at(ADDRESS, name, &packet), 0.0, "announce {n} on {name}");
                own.sent(ADDRESS, name, &packet, now);
            }
            now += 900.0;
        }
        let last_at = now - 900.0;
        let (data, packet) = announce(6);
        own.made(ADDRESS, &data, false, now);
        for name in ["a", "b", "c"] {
            assert_eq!(own.open_at(ADDRESS, name, &packet), last_at + COUNT_KEPT_SECS, "on {name}");
        }
        assert_eq!(own.open_at(ADDRESS, "a new one", &packet), 0.0, "a node that has heard none");
        assert_eq!(own.open_at(&[8; 16], "a", &packet), 0.0, "another address");
        // The last one is no news to them, whenever it goes out again.
        assert_eq!(own.open_at(ADDRESS, "a", &announce(5).1), 0.0);
        // Then it goes, and five more after it.
        now = last_at + COUNT_KEPT_SECS;
        for n in 6..12 {
            assert!(own.open_at(ADDRESS, "a", &announce(n).1) <= now, "announce {n}");
            own.sent(ADDRESS, "a", &announce(n).1, now);
        }
        assert_eq!(own.open_at(ADDRESS, "a", &announce(12).1), now + COUNT_KEPT_SECS);
        // One that comes just past the hour takes one off the count.
        let mut own = OwnAnnounces::default();
        for n in 0..6 {
            own.sent(ADDRESS, "a", &announce(n).1, now);
        }
        own.sent(ADDRESS, "a", &announce(6).1, now + TARGET_SECS);
        assert_eq!(own.open_at(ADDRESS, "a", &announce(7).1), 0.0);
        own.sent(ADDRESS, "a", &announce(7).1, now + TARGET_SECS);
        assert!(own.open_at(ADDRESS, "a", &announce(8).1) > now + TARGET_SECS);
    }

    /// A connection that comes up carries the announce the others have. Where
    /// it has that one itself it needs none, and where none has it any more, a
    /// new one is made.
    #[test]
    fn a_connection_carries_the_last_announce() {
        let mut own = OwnAnnounces::default();
        let now = 1_000_000.0;
        let repeat = |own: &OwnAnnounces, name: &str, now: f64| own.to_repeat(ADDRESS, SAYS, false, name, now);
        assert_eq!(repeat(&own, "a", now), None, "none was made");
        let (data, packet) = announce(1);
        own.made(ADDRESS, &data, false, now);
        assert_eq!(repeat(&own, "a", now), None, "none has it");
        own.waits(ADDRESS, "a", &packet);
        assert_eq!(repeat(&own, "b", now), Some(data.clone()), "it waits for its turn on a");
        own.sent(ADDRESS, "a", &packet, now);
        assert_eq!(repeat(&own, "b", now + 3000.0), Some(data.clone()));
        assert_eq!(repeat(&own, "a", now + 3000.0), None, "a has it");
        assert_eq!(own.carried_at(ADDRESS, SAYS, false, "a", now + 3000.0), Some(now));
        assert_eq!(own.carried_at(ADDRESS, SAYS, false, "b", now + 3000.0), None);

        assert_eq!(repeat(&own, "b", now + TARGET_SECS), None, "over an hour old");
        assert_eq!(own.to_repeat(ADDRESS, b"another name", false, "b", now), None);
        assert_eq!(own.to_repeat(ADDRESS, SAYS, true, "b", now), None, "a new one has a ratchet");

        // Gone for nine minutes, then for ten.
        own.lost("a", now + 100.0);
        assert_eq!(repeat(&own, "b", now + 200.0), None, "a is down");
        own.back("a", Keeps::PathsForTenMinutes, now + 100.0 + 540.0);
        assert_eq!(repeat(&own, "b", now + 700.0), Some(data.clone()));
        assert!(own.has_last(ADDRESS, "a"));
        own.lost("a", now + 700.0);
        own.back("a", Keeps::PathsForTenMinutes, now + 1300.0);
        assert!(!own.has_last(ADDRESS, "a"), "its node has forgotten it");
        assert_eq!(repeat(&own, "b", now + 1300.0), None);
        assert_eq!(own.carried_at(ADDRESS, SAYS, false, "a", now + 1300.0), None);

        // Those that hear a radio have it for as long as their paths.
        own.sent(ADDRESS, "a", &packet, now + 1300.0);
        own.lost("a", now + 1300.0);
        own.back("a", Keeps::Paths, now + 3000.0);
        assert!(own.has_last(ADDRESS, "a"));
    }

    /// An RTNode has lost the way to a phone whose Bluetooth link ended, and
    /// takes no announce again: it gets a new one. One that was made while the
    /// link was down is new to it.
    #[test]
    fn a_bluetooth_link_that_comes_back_gets_a_new_announce() {
        let mut own = OwnAnnounces::default();
        let mut now = 1_000_000.0;
        let (data, packet) = announce(1);
        own.made(ADDRESS, &data, false, now);
        own.sent(ADDRESS, "ble", &packet, now);
        own.sent(ADDRESS, "tcp", &packet, now);
        now += 60.0;
        own.lost("ble", now);
        own.back("ble", Keeps::Nothing, now + 1.0);
        assert!(!own.has_last(ADDRESS, "ble"));
        assert_eq!(own.carried_at(ADDRESS, SAYS, false, "ble", now), None);
        assert_eq!(own.to_repeat(ADDRESS, SAYS, false, "ble", now), None, "it has heard that one");
        assert!(own.has_last(ADDRESS, "tcp"));
        let (data, packet) = announce(2);
        own.made(ADDRESS, &data, false, now);
        own.sent(ADDRESS, "ble", &packet, now);
        assert!(own.has_last(ADDRESS, "ble"));
        own.sent(ADDRESS, "tcp", &packet, now);

        own.lost("ble", now);
        let (data, packet) = announce(3);
        own.made(ADDRESS, &data, false, now);
        own.sent(ADDRESS, "tcp", &packet, now);
        own.back("ble", Keeps::Nothing, now + 1.0);
        assert_eq!(own.to_repeat(ADDRESS, SAYS, false, "ble", now), Some(data), "one count for both");
    }

    /// A phone at the edge of an RTNode's range loses the link every two
    /// minutes. That takes no more than half of what the servers take in an
    /// hour. Where the link is all it has, the six are for it.
    #[test]
    fn a_bluetooth_link_that_comes_and_goes_leaves_some_for_the_servers() {
        for (servers, new_ones) in [(&["tcp"][..], 4), (&[], 6)] {
            let mut own = OwnAnnounces::default();
            let start = 1_000_000.0;
            let mut out = 0;
            for n in 0..30 {
                let now = start + f64::from(n) * 120.0;
                if n > 0 {
                    own.lost("ble", now - 5.0);
                    own.back("ble", Keeps::Nothing, now);
                }
                if own.carried_at(ADDRESS, SAYS, false, "ble", now).is_none() && own.to_repeat(ADDRESS, SAYS, false, "ble", now).is_none() {
                    let (data, packet) = announce(n);
                    own.made(ADDRESS, &data, false, now);
                    if own.open_at(ADDRESS, "ble", &packet) <= now {
                        out += 1;
                        ["ble"].iter().chain(servers).for_each(|name| own.sent(ADDRESS, name, &packet, now));
                    }
                }
            }
            assert_eq!(out, new_ones, "with {servers:?}");
            // A server that has forgotten the phone gets one at once.
            for name in servers {
                own.lost(name, start + 3000.0);
                own.back(name, Keeps::PathsForTenMinutes, start + 3650.0);
                assert_eq!(own.open_at(ADDRESS, name, &announce(99).1), 0.0);
            }
        }
    }

    /// One without a stamp goes out whenever it is made and counts for nothing.
    /// Where it follows one with a stamp, that one stays the last.
    #[test]
    fn an_announce_without_a_stamp_counts_for_nothing() {
        let mut own = OwnAnnounces::default();
        let now = 1_000_000.0;
        for n in 0..20 {
            let (data, packet) = announce_that_says(n, b"a name");
            own.made(ADDRESS, &data, false, now);
            assert_eq!(own.open_at(ADDRESS, "a", &packet), 0.0, "announce {n}");
            own.sent(ADDRESS, "a", &packet, now);
            assert!(own.has_last(ADDRESS, "a"));
        }
        for n in 20..26 {
            let (data, packet) = announce(n);
            own.made(ADDRESS, &data, false, now);
            assert_eq!(own.open_at(ADDRESS, "a", &packet), 0.0, "announce {n}");
            own.sent(ADDRESS, "a", &packet, now);
            let (bare, packet) = announce_that_says(n + 100, b"a name");
            own.made(ADDRESS, &bare, false, now);
            own.sent(ADDRESS, "a", &packet, now);
            assert!(own.is_on_its_way(ADDRESS, &packet, now));
            assert!(own.has_last(ADDRESS, "a"));
            assert_eq!(own.to_repeat(ADDRESS, SAYS, false, "b", now), Some(data));
        }
        assert_eq!(own.open_at(ADDRESS, "a", &announce(26).1), now + COUNT_KEPT_SECS);
        assert_eq!(own.open_at(ADDRESS, "a", &announce_that_says(126, b"a name").1), 0.0);
    }

    /// Where a connection doesn't have the announce that is going out on
    /// another, it doesn't wait for its turn.
    #[test]
    fn an_announce_on_its_way_waits_for_no_turn() {
        let mut own = OwnAnnounces::default();
        let (now, (data, packet)) = (1_000_000.0, announce(1));
        own.made(ADDRESS, &data, false, now);
        assert!(!own.is_on_its_way(ADDRESS, &packet, now));
        own.sent(ADDRESS, "a", &packet, now);
        assert!(own.is_on_its_way(ADDRESS, &packet, now + 1.0));
        assert!(!own.is_on_its_way(ADDRESS, &announce(2).1, now + 1.0));
        assert!(!own.is_on_its_way(ADDRESS, &packet, now + OWN_ANNOUNCE_SPACING_SECS));
    }

    /// A node goes on counting while an app is closed. What it left is taken up
    /// again, with the connections up until it was written.
    #[test]
    fn the_counts_outlive_the_process() {
        let mut own = OwnAnnounces::default();
        let now = 1_000_000.0;
        for n in 0..6 {
            own.sent(ADDRESS, "a", &announce(n).1, now);
        }
        let (data, packet) = announce(6);
        own.made(ADDRESS, &data, false, now + 60.0);
        own.sent(&[9; 16], "a", &packet, now - COUNT_KEPT_SECS);
        own.lost("a", 0.0);
        own.sent(ADDRESS, "b", &packet, now + 60.0);
        let kept = own.written(now + 300.0).expect("written");

        let mut own = OwnAnnounces { addresses: read(&kept).expect("read"), file: None };
        assert_eq!(own.addresses.len(), 1, "a count that no node has any more is dropped");
        assert_eq!(own.open_at(ADDRESS, "a", &announce(7).1), now + 60.0 + COUNT_KEPT_SECS, "a's node may have heard b's");
        assert!(!own.has_last(ADDRESS, "b"), "not before it is back");
        own.back("b", Keeps::PathsForTenMinutes, now + 300.0 + 590.0);
        assert!(own.has_last(ADDRESS, "b"));
        assert_eq!(own.to_repeat(ADDRESS, SAYS, false, "a", now + 900.0), Some(data));

        let mut own = OwnAnnounces { addresses: read(&kept).expect("read"), file: None };
        own.back("b", Keeps::PathsForTenMinutes, now + 300.0 + 600.0);
        assert!(!own.has_last(ADDRESS, "b"), "ten minutes after it was written");
        assert!(read(b"something else").is_none());
    }
}
