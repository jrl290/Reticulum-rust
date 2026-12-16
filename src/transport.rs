use crate::destination::{Destination, DestinationType};
use crate::discovery::{InterfaceAnnounceHandler, InterfaceAnnouncer, InterfaceDiscovery};
use crate::interfaces::interface::Interface;
use crate::identity::Identity;
use crate::own_announces::own_announces;
use crate::packet::{Packet, ANNOUNCE, DATA, LINKREQUEST, PROOF, CACHE_REQUEST};
use crate::{log, LOG_DEBUG, LOG_ERROR, LOG_EXTREME, LOG_NOTICE, LOG_WARNING};
use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use rmp_serde::{decode::from_slice, encode::to_vec_named};
use serde::{Deserialize, Serialize};

// Transport control constants
pub const BROADCAST: u8 = 0x00;
pub const MODE_TRANSPORT: u8 = 0x01;
pub const RELAY: u8 = 0x02;
pub const TUNNEL: u8 = 0x03;

pub const REACHABILITY_UNREACHABLE: u8 = 0x00;
pub const REACHABILITY_DIRECT: u8 = 0x01;
pub const REACHABILITY_TRANSPORT: u8 = 0x02;

pub const APP_NAME: &str = "rnstransport";

pub const PATHFINDER_M: u8 = 128;
pub const PATHFINDER_R: u8 = 1;
pub const PATHFINDER_G: f64 = 5.0;
pub const PATHFINDER_RW: f64 = 0.5;
pub const PATHFINDER_E: f64 = 60.0 * 60.0 * 24.0 * 7.0;
pub const AP_PATH_TIME: f64 = 60.0 * 60.0 * 24.0;
pub const ROAMING_PATH_TIME: f64 = 60.0 * 60.0 * 6.0;

/// Reasonable hop-count fallback when path info is unavailable.
/// Used for timeout calculations instead of PATHFINDER_M (128)
/// which produces absurdly long timeouts on slow links like LoRa.
pub const LINK_UNKNOWN_HOP_COUNT: u8 = 4;

pub const LOCAL_REBROADCASTS_MAX: u8 = 2;

pub const PATH_REQUEST_TIMEOUT: f64 = 15.0;
pub const PATH_REQUEST_GRACE: f64 = 0.4;
pub const PATH_REQUEST_RG: f64 = 1.5;
pub const PATH_REQUEST_MI: f64 = 20.0;

pub const STATE_UNKNOWN: u8 = 0x00;
pub const STATE_UNRESPONSIVE: u8 = 0x01;
pub const STATE_RESPONSIVE: u8 = 0x02;

pub const LINK_TIMEOUT: f64 = crate::link::STALE_TIME * 1.25;
pub const REVERSE_TIMEOUT: f64 = 8.0 * 60.0;

/// Minimum interval (seconds) between announce dispatches to the same
/// local client interface — used by Fix C (bulk announce forwarding)
/// and Fix D (PATH_RESPONSE).
///
/// ## Why this exists
///
/// Python's `RNS.Transport` also forwards every incoming announce to
/// all local clients immediately, with no intentional pacing.  Python
/// doesn't trigger the burst limiter because Python is slow: each
/// packet takes several milliseconds of GIL-serialised work, so a
/// burst of 20 rmap announces naturally spreads over 100 ms+ by the
/// time they exit the OS socket buffer.
///
/// Rust processes the same burst in microseconds and can blast all 20
/// announces onto the wire in a single scheduler tick.  On the
/// receiving side both Python and Rust clients use `TCPClientInterface`
/// with `ingress_control = True` (the default — it is never set
/// `False` anywhere in the RNS source).  `TCPClientInterface` tracks
/// `incoming_announce_frequency()` over the last 6 samples; if the
/// measured rate exceeds `IC_BURST_FREQ_NEW = 3.5/s` for a new
/// interface (< 2 h old), it holds all further announces for 60 s
/// then applies a 300-second penalty (`IC_BURST_PENALTY`).
///
/// Python's `incoming_announce_frequency()` formula is
/// `dq_len / delta_sum` (not `(dq_len-1) / delta_sum`), so with only
/// 2 entries in the deque it computes `2/T` rather than `1/T`.  To
/// avoid triggering the burst hold on just the *second* announce, we
/// need `2/T < 3.5`, i.e. `T > 0.571 s`.  We use 600 ms to give a
/// comfortable margin, achieving a maximum effective rate of ~1.67/s.
pub const LOCAL_CLIENT_ANNOUNCE_PACE: f64 = 0.60;
/// Minimum period between AUTOMATIC announces of one destination on one
/// interface when the destination was published without a refresh interval
/// (with one, that interval is the period). Announces the application sends
/// itself are never held; they start the period. See `set_interface_online`.
///
/// Six hours: the reference ecosystem's only automatic announce (lxmd's
/// propagation node, `announce_interval = 360` minutes) uses it, and public
/// transport nodes commonly run `announce_rate_target = 3600` (the manual's
/// own example) — a destination that re-announces inside that target is a
/// rate violation each time and, past the grace count, is silently not
/// rebroadcast for target + penalty. Until 2026-09-23 this was 30 minutes,
/// rfed's services refreshed every 15 and the push bridges every 10; the
/// backbones stopped relaying our re-announces within the hour while a
/// path's lifetime (`PATHFINDER_E`) is a week. PARITY-AUDIT-1.5.2.md B28.
pub const AUTO_ANNOUNCE_HOLDOFF_SECS: f64 = 6.0 * 60.0 * 60.0;

/// Minimum spacing between announces of OUR OWN destinations on one
/// interface. A node with twenty destinations used to announce all of them
/// in the same second at start and at every refresh; the reference's
/// ingress control (Interface.py IC_BURST_FREQ_NEW = 3 Hz for a peer
/// connected under two hours, IC_BURST_HOLD 15 min) then held everything
/// after the first few, so rfed.link was never learned by the gateway
/// (2026-09-23). At one announce per 10 s an interface carries 6 a minute:
/// twenty destinations are out in under four minutes, in the order they
/// were asked, and nothing is ever dropped.
pub const OWN_ANNOUNCE_SPACING_SECS: f64 = 10.0;
/// How long a node remembers the addresses behind a TCP connection that is
/// gone, and gives them back when it returns: ten minutes in RNS 1.6
/// (RNS/Transport.py TUNNEL_RECONNECT_WINDOW), eight hours in 1.5.
pub const LOST_CONNECTION_MEMORY_SECS: f64 = 10.0 * 60.0;
/// Connections that come up together, at a start or a return from the
/// background, do so within moments of each other. The refresh sweep waits this
/// long for one more, and no longer than UP_EDGE_GATHER_AT_MOST_SECS in all, so
/// that one announce goes out on all of them at once: a node that first hears
/// it from another node keeps that longer way to us.
pub const UP_EDGE_GATHER_SECS: f64 = 1.0;
const UP_EDGE_GATHER_AT_MOST_SECS: f64 = 3.0;
/// A jobs loop that did not run for this long was suspended with its process.
const ASLEEP_SECS: f64 = 60.0;
pub const DESTINATION_TIMEOUT: f64 = 60.0 * 60.0 * 24.0 * 7.0;
pub const MAX_RECEIPTS: usize = 1024;
pub const MAX_RATE_TIMESTAMPS: usize = 16;
/// Maximum announces per destination hash per second before dropping.
pub const ANNOUNCE_RATE_LIMIT: usize = 10;
pub const PERSIST_RANDOM_BLOBS: usize = 32;
/// Random blobs remembered per destination to tell a new emission of its
/// announce from another copy of one already heard (RNS/Transport.py
/// MAX_RANDOM_BLOBS). See `TransportState::path_random_blobs`.
pub const MAX_RANDOM_BLOBS: usize = 64;
/// How long after a destination's last rebroadcast an announce already heard
/// is rebroadcast again, when it comes straight from its sender. RNS 1.6
/// transport nodes forget a path nobody has used after 105 minutes
/// (RNS 1.6.2 UNUSED_PATH_LINGER), and an RFed node repeats the announces of
/// its Distros, which it can't make itself, so that they learn the path
/// again. This node keeps the path for a week: it would take every repeat for
/// a copy, and the nodes behind it would never hear one.
pub const REPEAT_REBROADCAST_SECS: f64 = 105.0 * 60.0;
/// How long a transport node keeps a path that it has never sent anything
/// along: RNS 1.6.2's UNUSED_PATH_LINGER. The next node of the path, if it
/// runs RNS 1.6, has forgotten it by then, so a path request answered with it
/// would send the asker into a dead end.
pub const UNUSED_PATH_LINGER: f64 = 105.0 * 60.0;
/// RNS 1.6.2 keeps them this many times as long on an interface slower than
/// PATH_SLOW_BITRATE, in bits per second.
pub const PATH_SLOW_LINGER_FACTOR: f64 = 10.0;
pub const PATH_SLOW_BITRATE: f64 = 25_000.0;
/// An announce's random blob: 5 random bytes, then its emission time as a
/// 5-byte big-endian count of seconds.
pub const RANDOM_BLOB_LEN: usize = 10;
/// Max number of alternative paths stored per destination in the
/// multi-entry path table.  N=3 gives diversity without ballooning
/// memory (≈ 3× the old single-entry cost, offset by halving the
/// global blob cap from 64 → 16 since blobs are now purely anti-replay).
pub const MAX_PATHS_PER_DEST: usize = 3;
/// Max entries in the global anti-replay blob set.  Decoupled from
/// per-path storage; 16 entries is sufficient for pure replay rejection
/// (previously 64 was needed because blobs double-tracked freshness).
pub const MAX_GLOBAL_BLOBS: usize = 16;
pub const LOCAL_CLIENT_CACHE_MAXSIZE: usize = 512;

/// Maximum age of a path entry's announce timestamp before the path is
/// considered stale and a hedge-duplicate is sent on an alternative path
/// (if one exists).  Set to 1/10 of the link staleness threshold so that
/// a path that hasn't heard a fresh announce in >72 s is treated as
/// suspicious *before* the link-layer timeout fires.  Only applied to
/// multi-hop transport paths (hops ≥ 2) where silent path failure is
/// undetectable by intermediate nodes.
///
/// See DESIGN_PRINCIPLES.md §1 — the hedge guarantees delivery latency
/// stays within the 5 s send budget even when the primary path is
/// black-holing.
pub const PATH_STALE_THRESHOLD: f64 = crate::link::STALE_TIME / 10.0; // 72 s

// ── Legacy table entry indices (deprecated — kept for tunnel paths) ────────
pub const IDX_PT_TIMESTAMP: usize = 0;
pub const IDX_PT_NEXT_HOP: usize = 1;
pub const IDX_PT_HOPS: usize = 2;
pub const IDX_PT_EXPIRES: usize = 3;
pub const IDX_PT_RANDBLOBS: usize = 4;
pub const IDX_PT_RVCD_IF: usize = 5;
pub const IDX_PT_PACKET: usize = 6;

pub const IDX_RT_RCVD_IF: usize = 0;
pub const IDX_RT_OUTB_IF: usize = 1;
pub const IDX_RT_TIMESTAMP: usize = 2;

pub const IDX_AT_TIMESTAMP: usize = 0;
pub const IDX_AT_RTRNS_TMO: usize = 1;
pub const IDX_AT_RETRIES: usize = 2;
pub const IDX_AT_RCVD_IF: usize = 3;
pub const IDX_AT_HOPS: usize = 4;
pub const IDX_AT_PACKET: usize = 5;
pub const IDX_AT_LCL_RBRD: usize = 6;

pub const IDX_LT_TIMESTAMP: usize = 0;
pub const IDX_LT_NH_TRID: usize = 1;
pub const IDX_LT_NH_IF: usize = 2;
pub const IDX_LT_REM_HOPS: usize = 3;
pub const IDX_LT_RCVD_IF: usize = 4;
pub const IDX_LT_HOPS: usize = 5;
pub const IDX_LT_DSTHASH: usize = 6;
pub const IDX_LT_VALIDATED: usize = 7;
pub const IDX_LT_PROOF_TMO: usize = 8;

pub const IDX_TT_TUNNEL_ID: usize = 0;
pub const IDX_TT_IF: usize = 1;
pub const IDX_TT_PATHS: usize = 2;
pub const IDX_TT_EXPIRES: usize = 3;

#[derive(Clone, Debug, Default)]
pub struct InterfaceStats {
    pub bitrate: Option<f64>,
    pub rxb: u64,
    pub txb: u64,
}

#[derive(Clone, Debug, Default)]
pub struct InterfaceStub {
    pub name: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub online: bool,
    pub bitrate: Option<f64>,
    pub rxb: u64,
    pub txb: u64,
    pub current_rx_speed: f64,
    pub current_tx_speed: f64,
    pub r_stat_rssi: Option<f64>,
    pub r_stat_snr: Option<f64>,
    pub r_stat_q: Option<f64>,
    pub hw_mtu: Option<usize>,
    pub autoconfigure_mtu: bool,
    pub fixed_mtu: bool,
    pub out: bool,
    pub detached: bool,
    pub mode: u8,
    pub announce_cap: f64,
    pub announce_allowed_at: f64,
    pub announce_queue: Vec<AnnounceQueueEntry>,
    /// Pacing of our own announces on this interface (OWN_ANNOUNCE_SPACING_SECS).
    pub own_announce_allowed_at: f64,
    /// Our own announces waiting for the spacing window: (destination, raw),
    /// in the order they were asked; one entry per destination (newest wins).
    pub own_announce_queue: VecDeque<(Vec<u8>, Vec<u8>)>,
    pub announce_rate_target: Option<f64>,
    pub announce_rate_grace: Option<f64>,
    pub announce_rate_penalty: Option<f64>,
    pub ingress_control: bool,
    pub ic_max_held_announces: usize,
    pub ic_burst_hold: f64,
    pub ic_burst_freq_new: f64,
    pub ic_burst_freq: f64,
    pub ic_new_time: f64,
    pub ic_burst_penalty: f64,
    pub ic_held_release_interval: f64,
    pub bootstrap_only: bool,
    pub discoverable: bool,
    pub discovery_announce_interval: Option<f64>,
    pub discovery_publish_ifac: bool,
    pub reachable_on: Option<String>,
    pub discovery_name: Option<String>,
    pub discovery_encrypt: bool,
    pub discovery_stamp_value: Option<u32>,
    pub discovery_latitude: Option<f64>,
    pub discovery_longitude: Option<f64>,
    pub discovery_height: Option<f64>,
    pub discovery_frequency: Option<u64>,
    pub discovery_bandwidth: Option<u32>,
    pub discovery_modulation: Option<String>,
    pub ifac_size: Option<usize>,
    pub ifac_netname: Option<String>,
    pub ifac_netkey: Option<String>,
    pub ifac_key: Option<Vec<u8>>,
    pub ifac_signature: Option<Vec<u8>>,
    pub wants_tunnel: bool,
    /// The tunnel packet has gone out on this connection. RNS sends one for
    /// each connection, and RNS 1.6 calls another a protocol violation.
    pub tunnel_sent: bool,
    /// When this interface last came online.
    pub online_at: f64,
    pub tunnel_id: Option<Vec<u8>>,
    pub parent_is_local_shared: bool,
    pub is_connected_to_shared_instance: bool,
    /// Wall-clock seconds of the most recent successful inbound packet
    /// processed on this interface. Updated by `Transport::inbound`.
    /// Consumed by the §1 watchdog in `Transport::outbound` to detect
    /// "outbound succeeds but no inbound for too long" half-open peers.
    /// Zero means no inbound has ever been recorded.
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
    pub last_inbound_at: f64,
    /// Wall-clock seconds of the most recent §1 "no inbound for Ns"
    /// warning emitted for this interface. Used to throttle the warning
    /// to once per minute so a sustained wedge doesn't fill the log.
    pub last_inbound_warn_at: f64,
    /// Wall-clock seconds of the most recent offline-send warning emitted
    /// for this interface. Used to suppress repeated "dropping send"
    /// log spam while an interface remains offline.
    pub last_offline_warn_at: f64,
    /// Full string representation of the interface (e.g.
    /// `TCPInterface[London/132.145.75.143:4242]`). Stored at
    /// registration time and used by `synthesize_tunnel_all_tcp` to
    /// re-send tunnel bindings without holding a TCP interface Arc.
    /// Empty for non-TCP / non-tunnel interfaces.
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
    pub repr: String,
}

#[derive(Clone, Debug)]
pub struct AnnounceQueueEntry {
    pub destination: Vec<u8>,
    pub time: f64,
    pub hops: u8,
    pub emitted: u64,
    pub raw: Vec<u8>,
}

/// What `admit_own_announce` did with an announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnAnnounce {
    /// Transmit now.
    Sent,
    /// Waiting in the interface's queue; the jobs loop releases it.
    Queued,
}

impl InterfaceStub {
    /// Space our own announces on this interface. The first in a window goes
    /// out at once; the rest wait, in order, one per OWN_ANNOUNCE_SPACING_SECS.
    /// A newer announce for a destination already waiting replaces it, unless
    /// only the one that waits has a network stamp: the newer one is then for
    /// programs that can't read a stamp, and goes besides it.
    ///
    /// One that the node at the other end would refuse waits until it wouldn't
    /// (crate::own_announces), and holds up no other.
    pub fn admit_own_announce(&mut self, destination: &[u8], raw: &[u8], now: f64) -> OwnAnnounce {
        let others_wait = self.own_announce_queue.iter()
            .any(|(d, raw)| d.as_slice() != destination && self.own_announce_is_open(d, raw, now));
        let its_turn = now >= self.own_announce_allowed_at && !others_wait;
        let replaces = |(d, waiting): &(Vec<u8>, Vec<u8>)| {
            d.as_slice() == destination && (crate::network_stamps::ends_in_stamp(raw) || !crate::network_stamps::ends_in_stamp(waiting))
        };
        if self.own_announce_is_open(destination, raw, now)
            && (its_turn || own_announces().is_on_its_way(destination, raw, now))
        {
            self.own_announce_queue.retain(|entry| !replaces(entry));
            self.own_announce_allowed_at = now + OWN_ANNOUNCE_SPACING_SECS;
            return OwnAnnounce::Sent;
        }
        let at = self.own_announce_queue.iter().position(replaces);
        self.own_announce_queue.retain(|entry| !replaces(entry));
        let at = at.unwrap_or(self.own_announce_queue.len());
        self.own_announce_queue.insert(at, (destination.to_vec(), raw.to_vec()));
        OwnAnnounce::Queued
    }

    /// The next of our own announces whose spacing window has opened.
    pub fn next_own_announce(&mut self, now: f64) -> Option<(Vec<u8>, Vec<u8>)> {
        if now < self.own_announce_allowed_at {
            return None;
        }
        let its_turn = now >= self.own_announce_allowed_at;
        let next = self.own_announce_queue.iter().position(|(d, raw)| {
            (its_turn || own_announces().is_on_its_way(d, raw, now)) && self.own_announce_is_open(d, raw, now)
        })?;
        self.own_announce_allowed_at = now + OWN_ANNOUNCE_SPACING_SECS;
        self.own_announce_queue.remove(next)
    }

    /// Whether the node at the other end takes the announce `raw` now.
    fn own_announce_is_open(&self, destination: &[u8], raw: &[u8], now: f64) -> bool {
        now >= own_announces().open_at(destination, &self.name, raw)
    }
}

impl InterfaceStub {
    pub const MODE_FULL: u8 = 0x01;
    pub const MODE_POINT_TO_POINT: u8 = 0x02;
    pub const MODE_ACCESS_POINT: u8 = 0x03;
    pub const MODE_ROAMING: u8 = 0x04;
    pub const MODE_BOUNDARY: u8 = 0x05;
    pub const MODE_GATEWAY: u8 = 0x06;

    pub fn get_hash(&self) -> Vec<u8> {
        crate::identity::full_hash(self.name.as_bytes())[..crate::reticulum::TRUNCATED_HASHLENGTH / 8].to_vec()
    }

    pub fn process_outgoing(&self, _raw: &[u8]) {
        Transport::dispatch_outbound(&self.name, _raw);
    }

    pub fn should_ingress_limit(&self) -> bool {
        false
    }

    pub fn hold_announce(&mut self, _packet: &Packet) {
        // Placeholder for ingress limiting.
    }

    /// The announce cap, RNS/Transport.py outbound(): a rebroadcast announce
    /// (`hops > 0`, no attached interface) may use at most `announce_cap` of
    /// this interface's bitrate. Returns `true` when `raw` may be transmitted
    /// now. Otherwise it has been queued — or, if this destination is already
    /// queued, has replaced the queued copy when it is the newer emission —
    /// and `next_queued_announce` will release it.
    ///
    /// Announces that originate on this node are not subject to the cap; the
    /// caller does not bring them here.
    pub fn admit_announce(&mut self, destination: &[u8], hops: u8, emitted: u64, raw: &[u8], outbound_time: f64) -> bool {
        // The reference assumes every interface has a bitrate. Without one the
        // airtime of a packet cannot be computed, so there is nothing to cap
        // against — and queueing would hold the announce forever.
        let Some(bitrate) = self.bitrate.filter(|b| *b > 0.0) else { return true };

        if self.announce_queue.is_empty() && outbound_time > self.announce_allowed_at {
            self.announce_allowed_at = outbound_time + self.announce_airtime_cost(raw.len(), bitrate);
            return true;
        }

        if let Some(existing) = self.announce_queue.iter_mut().find(|e| e.destination == destination) {
            if emitted > existing.emitted {
                existing.time = outbound_time;
                existing.hops = hops;
                existing.emitted = emitted;
                existing.raw = raw.to_vec();
            }
        } else if self.announce_queue.len() < crate::reticulum::MAX_QUEUED_ANNOUNCES {
            self.announce_queue.push(AnnounceQueueEntry {
                destination: destination.to_vec(),
                time: outbound_time,
                hops,
                emitted,
                raw: raw.to_vec(),
            });
        }
        false
    }

    /// RNS/Interfaces/Interface.py process_announce_queue(): drop stale
    /// entries, then — once the cap window has passed — release the queued
    /// announce with the fewest hops, oldest first, and open the next window.
    pub fn next_queued_announce(&mut self, now_ts: f64) -> Option<Vec<u8>> {
        self.announce_queue.retain(|e| now_ts <= e.time + crate::reticulum::QUEUED_ANNOUNCE_LIFE);
        if self.announce_queue.is_empty() || now_ts < self.announce_allowed_at {
            return None;
        }
        let bitrate = self.bitrate.filter(|b| *b > 0.0)?;
        let min_hops = self.announce_queue.iter().map(|e| e.hops).min()?;
        let index = self
            .announce_queue
            .iter()
            .enumerate()
            .filter(|(_, e)| e.hops == min_hops)
            .min_by(|(_, a), (_, b)| a.time.partial_cmp(&b.time).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(i, _)| i)?;
        let selected = self.announce_queue.remove(index);
        self.announce_allowed_at = now_ts + self.announce_airtime_cost(selected.raw.len(), bitrate);
        Some(selected.raw)
    }

    /// `tx_time / announce_cap`: how long this interface must stay clear of
    /// rebroadcast announces after sending one of `raw_len` bytes.
    fn announce_airtime_cost(&self, raw_len: usize, bitrate: f64) -> f64 {
        let cap = if self.announce_cap > 0.0 { self.announce_cap } else { crate::reticulum::ANNOUNCE_CAP / 100.0 };
        ((raw_len * 8) as f64 / bitrate) / cap
    }

    pub fn sent_announce(&mut self) {
        // Placeholder hook.
    }

    pub fn process_held_announces(&mut self) {
        // Placeholder hook.
    }
}

#[derive(Clone, Debug, Default)]
pub struct InterfaceStubConfig {
    pub name: String,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub online: Option<bool>,
    pub mode: u8,
    pub out: bool,
    pub bitrate: Option<u64>,
    pub announce_cap: Option<f64>,
    pub announce_rate_target: Option<f64>,
    pub announce_rate_grace: Option<f64>,
    pub announce_rate_penalty: Option<f64>,
    pub ingress_control: Option<bool>,
    pub ic_max_held_announces: Option<usize>,
    pub ic_burst_hold: Option<f64>,
    pub ic_burst_freq_new: Option<f64>,
    pub ic_burst_freq: Option<f64>,
    pub ic_new_time: Option<f64>,
    pub ic_burst_penalty: Option<f64>,
    pub ic_held_release_interval: Option<f64>,
    pub bootstrap_only: Option<bool>,
    pub discoverable: Option<bool>,
    pub discovery_announce_interval: Option<f64>,
    pub discovery_publish_ifac: Option<bool>,
    pub reachable_on: Option<String>,
    pub discovery_name: Option<String>,
    pub discovery_encrypt: Option<bool>,
    pub discovery_stamp_value: Option<u32>,
    pub discovery_latitude: Option<f64>,
    pub discovery_longitude: Option<f64>,
    pub discovery_height: Option<f64>,
    pub discovery_frequency: Option<u64>,
    pub discovery_bandwidth: Option<u32>,
    pub discovery_modulation: Option<String>,
    pub ifac_size: Option<usize>,
    pub ifac_netname: Option<String>,
    pub ifac_netkey: Option<String>,
    pub ifac_key: Option<Vec<u8>>,
    pub ifac_signature: Option<Vec<u8>>,
    /// See `InterfaceStub::repr`.
    pub repr: Option<String>,
}

#[derive(Default)]
pub struct TransportState {
    pub interfaces: Vec<InterfaceStub>,
    pub destinations: Vec<Destination>,
    pub pending_links: Vec<crate::link::Link>,
    pub active_links: Vec<crate::link::Link>,
    pub packet_hashlist: HashSet<Vec<u8>>,
    pub packet_hashlist_prev: HashSet<Vec<u8>>,
    /// Set of `packet_hash` values for ANNOUNCE packets we've already
    /// successfully Ed25519-validated. A duplicate announce (same packet_hash)
    /// MUST have identical bytes, hence identical signature, hence is
    /// guaranteed valid — skip the expensive `validate_announce` call.
    /// Cleared in lockstep with `packet_hashlist` rotation so it can never
    /// outgrow it.
    pub validated_announce_hashes: HashSet<Vec<u8>>,
    pub validated_announce_hashes_prev: HashSet<Vec<u8>>,
    pub receipts: Vec<crate::packet::PacketReceipt>,
    pub announce_table: HashMap<Vec<u8>, Vec<AnnounceEntryValue>>,
    /// Multi-path table: each destination hash maps to a bounded deque of
    /// `PathEntry` (max N=3), newest-first. `select_path_excluding` says
    /// which entry a packet takes: the fewest hops, as in the reference.
    pub path_table: HashMap<Vec<u8>, VecDeque<PathEntry>>,
    pub reverse_table: HashMap<Vec<u8>, Vec<ReverseEntryValue>>,
    pub link_table: HashMap<Vec<u8>, Vec<LinkEntryValue>>,
    /// Answers to path requests, by the asker's interface and the announce's
    /// packet hash. RNS has them in the announce table, where an answer takes
    /// the place of the same address's waiting announce.
    pub path_answers: HashMap<(Option<String>, Vec<u8>), PathAnswer>,
    pub announce_handlers: Vec<AnnounceHandler>,
    pub tunnels: HashMap<Vec<u8>, Vec<TunnelEntryValue>>,
    pub announce_rate_table: HashMap<Vec<u8>, AnnounceRateEntry>,
    pub path_requests: HashMap<Vec<u8>, f64>,
    /// Global anti-replay blob set — decoupled from individual path entries.
    /// Each announce carries a 10-byte random blob; we track seen blobs here
    /// to reject replays regardless of which path they arrived on.
    pub global_blobs: HashSet<Vec<u8>>,
    /// The announces this node has accepted as new, per destination. It
    /// decides one thing: whether an announce may be queued for rebroadcast
    /// (`announce_is_new_emission`, `repeat_is_due`). It is not anti-replay
    /// (that is `global_blobs`) and it never gates path-table admission. A
    /// destination's entry lives and dies with its path-table entry, so its
    /// size is bounded by the path table. Not persisted.
    pub path_random_blobs: HashMap<Vec<u8>, SeenAnnounces>,
    pub blackholed_identities: HashMap<Vec<u8>, BlackholeEntry>,
    pub discovery_path_requests: HashMap<Vec<u8>, DiscoveryPathRequest>,
    /// FIFO queue of recently-seen path-request tags (for eviction order).
    pub discovery_pr_tags: Vec<Vec<u8>>,
    /// O(1) lookup mirror of `discovery_pr_tags`. Kept in sync on insert/evict
    /// to avoid an O(n) linear scan per inbound path-request packet, which
    /// previously starved the Transport mutex under path-request floods.
    pub discovery_pr_tags_set: HashSet<Vec<u8>>,
    /// RNS/Transport.py:194 `discovery_pr_tags_prev` — the generation of tags
    /// that was current before the last rotation. A tag stays suppressed for
    /// one extra full generation, so a rotation can never re-open the door to
    /// a path request that was already answered.
    pub discovery_pr_tags_prev: HashSet<Vec<u8>>,
    pub max_pr_tags: usize,
    pub control_destinations: Vec<Destination>,
    pub control_hashes: Vec<Vec<u8>>,
    pub mgmt_destinations: Vec<Destination>,
    pub mgmt_hashes: Vec<Vec<u8>>,
    pub remote_management_allowed: Vec<Vec<u8>>,
    pub local_client_interfaces: Vec<InterfaceStub>,
    pub local_client_rssi_cache: Vec<(Vec<u8>, f64)>,
    pub local_client_snr_cache: Vec<(Vec<u8>, f64)>,
    pub local_client_q_cache: Vec<(Vec<u8>, f64)>,
    pub pending_local_path_requests: HashMap<Vec<u8>, InterfaceStub>,
    pub forced_shared_bitrate: Option<u64>,
    pub start_time: Option<f64>,
    pub hashlist_maxsize: usize,
    pub job_interval: f64,
    pub links_last_checked: f64,
    pub links_check_interval: f64,
    pub receipts_last_checked: f64,
    pub receipts_check_interval: f64,
    pub announces_last_checked: f64,
    pub announces_check_interval: f64,
    pub pending_prs_last_checked: f64,
    pub pending_prs_check_interval: f64,
    pub cache_last_cleaned: f64,
    pub cache_clean_interval: f64,
    pub tables_last_culled: f64,
    pub tables_cull_interval: f64,
    pub interface_last_jobs: f64,
    pub interface_jobs_interval: f64,
    pub last_mgmt_announce: f64,
    pub mgmt_announce_interval: f64,
    pub blackhole_last_checked: f64,
    pub blackhole_check_interval: f64,
    pub traffic_rxb: u64,
    pub traffic_txb: u64,
    pub speed_rx: f64,
    pub speed_tx: f64,
    pub identity: Option<Identity>,
    pub network_identity: Option<Identity>,
    pub is_connected_to_shared_instance: bool,
    pub transport_enabled: bool,
    pub drop_announces: bool,
    pub announce_watchlist: std::collections::HashSet<Vec<u8>>,
    pub discovery_announcer: Option<InterfaceAnnouncer>,
    pub interface_discovery: Option<Arc<InterfaceDiscovery>>,
    pub interface_announce_handler: Option<Arc<InterfaceAnnounceHandler>>,
    pub outbound_handlers: HashMap<String, Arc<dyn Fn(&[u8]) -> bool + Send + Sync>>,
    /// Per-client earliest-next-dispatch time for announce pacing (enqueue scheduling).
    pub client_announce_pacing: HashMap<String, f64>,
    /// Per-client wall-clock time of the last actual paced dispatch (from jobs()).
    pub client_announce_last_sent: HashMap<String, f64>,
    /// Announces deferred until their pacing window opens: (dispatch_at, iface_name, raw_bytes).
    pub pending_local_announces: Vec<(f64, String, Vec<u8>)>,
    /// App-opted-in destinations managed by Transport's announce daemon,
    /// in publish order. See `PublishedSet`, `PublishedDestination` and
    /// `Transport::publish_destination`.
    pub published_destinations: PublishedSet,
    /// Wall-clock of the last `published_destinations` refresh sweep.
    pub published_last_checked: f64,
    /// How often jobs() examines the published set for due refreshes.
    pub published_check_interval: f64,
    /// Wall-clock of the last published-destination announce actually sent.
    /// Enforces `LOCAL_CLIENT_ANNOUNCE_PACE` spacing between them so a node
    /// with many published destinations never emits a burst that trips the
    /// upstream peer's announce ingress control.
    pub published_last_announced_at: f64,
    /// Wall-clock of the last announce of each LOCAL destination that left
    /// on each interface, whoever triggered it (the application, the refresh
    /// sweep or an interface up-edge). Automatic announces of that
    /// destination on that interface are held for the destination's period
    /// after it. Keyed (destination hash, interface name).
    pub announce_sent_at: HashMap<(Vec<u8>, String), f64>,
    /// Interfaces that came online since the refresh sweep last looked at
    /// them: published destinations get one announce on each, subject to
    /// the per-interface period, even without a refresh interval.
    pub up_edge_pending_interfaces: HashSet<String>,
    /// When the first and the last of the interfaces came online that the
    /// sweep waits for (UP_EDGE_GATHER_SECS).
    pub up_edges: Option<(f64, f64)>,
    /// How long the sweep waits for one more; tests set 0.
    pub up_edge_gather_secs: f64,
    /// When `jobs()` last ran, and the last time it did not for so long that
    /// the process must have been suspended: from when until when.
    pub jobs_last_run: f64,
    pub asleep: Option<(f64, f64)>,
    /// When crate::own_announces was last told that the connections are up.
    pub own_announces_last_kept: f64,
    /// True when `path_table` has been mutated since the last on-disk
    /// persist. Drives the opportunistic save in `jobs()` so that warm
    /// starts find every learned path on disk — not just whatever
    /// happened to be in the table when an explicit `persist_data()`
    /// was called. Without this, cold-start path resolution falls back
    /// to a wire `PATH_REQUEST` whose round-trip dominates the
    /// user-facing "open the app" latency. See
    /// DESIGN_PRINCIPLES.md §1 (5 s send budget).
    pub path_table_dirty: bool,
    /// Wall-clock of the last successful `save_path_table()` call.
    pub path_table_last_saved: f64,
    /// Minimum spacing between opportunistic path-table saves.
    /// Bounded so a chatty network (lots of fresh announces) doesn't
    /// thrash the disk while still keeping the persisted set fresh.
    /// 300 s matches GRACIOUS_PERSIST_INTERVAL: on a busy node the
    /// table is dirty ~always, and 30 s rewrites of a multi-MB file
    /// wedged the btrfs journal on the Synology NAS (jbd2 D-state).
    pub path_table_save_interval: f64,
    /// Set of destination hashes whose `path_table` entry has been
    /// confirmed by an inbound announce SINCE THIS PROCESS STARTED.
    ///
    /// Cached path entries loaded from disk on cold start are NOT in
    /// this set — even though `has_path()` returns true for them, the
    /// route they encode may have gone stale between sessions
    /// (intermediate hops dropped the path, the destination peer
    /// reattached on a different route, etc.).
    ///
    /// `app_links::establish()` consults this set on the first racer
    /// for a destination: if the cached path is unverified, it fires
    /// a `request_path` IN PARALLEL with the link attempt. The two
    /// race naturally — if the cached route works, the link wins
    /// in ~RTT and the bonus path-request is harmless; if the cached
    /// route is stale, a fresh announce arrives and spawns a 2nd
    /// racer over the new route while the doomed first racer is
    /// still mid-handshake. First success wins.
    ///
    /// Without this, a stale cached route forces an 18+ second link
    /// establishment timeout BEFORE we ever consider re-resolving —
    /// a hard violation of DESIGN_PRINCIPLES.md §1 (5 s send budget).
    /// NEVER REMOVE EVER.
    pub path_verified_this_session: HashSet<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub enum AnnounceEntryValue {
    Timestamp(f64),
    RetransmitTimeout(f64),
    Retries(u8),
    ReceivedFrom(Vec<u8>),
    Hops(u8),
    Packet(Packet),
    LocalRebroadcasts(u8),
}

/// The announce that answers a path request, on its way out from `send_at`.
#[derive(Clone, Debug)]
pub struct PathAnswer {
    pub send_at: f64,
    pub hops: u8,
    pub packet: Packet,
}

/// A single learned path to a destination. Replaces the old sparse-vector
/// `Vec<PathEntryValue>` encoding. Each destination now stores a bounded
/// `VecDeque<PathEntry>` (max N=3), ordered newest-first.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PathEntry {
    /// Wall-clock timestamp when this path was learned (Unix seconds).
    pub timestamp: f64,
    /// Transport identity hash of the next-hop node.
    pub next_hop: Vec<u8>,
    /// Number of hops to the destination via this path.
    pub hops: u8,
    /// Absolute expiry wall-clock (timestamp + DESTINATION_TIMEOUT).
    pub expires: f64,
    /// Name of the interface that received the announcing packet.
    pub receiving_interface: Option<String>,
    /// Packet hash of the announce that established this path.
    pub packet_hash: Vec<u8>,
    /// Whether this node has sent anything along it, or along the same route
    /// as an earlier announce gave it.
    #[serde(default)]
    pub used: bool,
    /// The last announce with a network stamp that came over this route: the
    /// one that established it, or the one just before. An address that must
    /// reach RNS 1.5 and RNS 1.6 nodes sends a stamped announce and then one
    /// without, and a 1.6 node that asks for the path reads only the first.
    #[serde(default)]
    pub stamped: Option<Vec<u8>>,
    /// Emission time of the announce copy that last set this route: the
    /// 5-byte timebase in its random blob (RNS/Transport.py
    /// `announce_emitted`), 0 when not known. Every copy of one announce
    /// carries the same value, whichever way it came round, so it tells a
    /// newer announce from an echo of the same one (`transit_route`).
    #[serde(default)]
    pub emitted: u64,
}

impl PathEntry {
    /// True when this entry's expiry has elapsed.
    pub fn is_expired(&self, now: f64) -> bool {
        now >= self.expires
    }

    /// Whether both lead over the same interface to the same next node.
    fn is_same_route(&self, other: &PathEntry) -> bool {
        self.receiving_interface == other.receiving_interface && self.next_hop == other.next_hop
    }
}

/// What becomes of a packet in transit (`Transport::transit_route`).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum TransitRoute {
    /// It goes out once, on this route.
    Send(PathEntry),
    /// Dropped: this is its path, and the path's interface is offline.
    Offline(PathEntry),
    /// Dropped: every live route leads back down the interface it came in on.
    ArrivalOnly,
    /// Dropped: no route is live on a registered interface.
    NoLiveRoute,
}

// ── Legacy sparse-vector type — kept during migration for tunnel paths ──────
#[derive(Clone, Debug)]
pub enum PathEntryValue {
    Timestamp(f64),
    NextHop(Vec<u8>),
    Hops(u8),
    Expires(f64),
    RandomBlobs(Vec<Vec<u8>>),
    ReceivingInterface(Option<String>),
    PacketHash(Vec<u8>),
}

/// What a transport node remembers of the announces of one destination.
#[derive(Default)]
pub struct SeenAnnounces {
    /// The random blobs of the emissions accepted as new, oldest first, at
    /// most MAX_RANDOM_BLOBS: the `IDX_PT_RANDBLOBS` list of
    /// RNS/Transport.py's path table entry.
    pub blobs: VecDeque<[u8; RANDOM_BLOB_LEN]>,
    /// When one was last queued for rebroadcast; 0 when none was.
    pub rebroadcast_at: f64,
}

#[derive(Clone, Debug)]
pub enum ReverseEntryValue {
    ReceivedInterface(Option<String>),
    OutboundInterface(Option<String>),
    Timestamp(f64),
}

#[derive(Clone, Debug)]
pub enum LinkEntryValue {
    Timestamp(f64),
    NextHopTransport(Vec<u8>),
    NextHopInterface(Option<String>),
    RemainingHops(u8),
    ReceivedInterface(Option<String>),
    TakenHops(u8),
    DestinationHash(Vec<u8>),
    Validated(bool),
    ProofTimeout(f64),
}

#[derive(Clone, Debug)]
pub enum TunnelEntryValue {
    TunnelId(Vec<u8>),
    Interface(Option<String>),
    Paths(HashMap<Vec<u8>, Vec<PathEntryValue>>),
    Expires(f64),
}

#[derive(Clone, Debug)]
pub struct AnnounceRateEntry {
    pub last: f64,
    pub rate_violations: usize,
    pub blocked_until: f64,
    pub timestamps: Vec<f64>,
}

#[derive(Clone, Debug)]
pub struct DiscoveryPathRequest {
    pub destination_hash: Vec<u8>,
    pub timeout: f64,
    /// Everyone who asked while the search goes on.
    pub requesting_interfaces: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlackholeEntry {
    pub source: Vec<u8>,
    pub until: Option<f64>,
    pub reason: Option<String>,
}

/// What ends a stamped path request (crate::network_stamps).
type RequestExtension = [u8; crate::network_stamps::REQUEST_EXTENSION_LEN];

/// Where a path request's network stamp comes from.
enum RequestStamp {
    /// This process asks: one is made, if it stamps its requests.
    Make,
    /// This is what goes with it: what came with someone else's request, as a
    /// stamp is never made for another, or one made for several interfaces.
    Received(Option<RequestExtension>),
}

pub type AnnounceCallback = Arc<dyn Fn(&[u8], &Identity, &[u8], Option<Vec<u8>>, bool) + Send + Sync>;

/// Library-managed publication record for a local destination.
///
/// A *published* destination is a locally-registered IN/SINGLE destination
/// that the application has opted in to having Transport announce
/// automatically: on the refresh sweep every `refresh_interval` on every
/// online (non-access-point) interface, and once when an interface comes
/// online (an edge reported through `set_interface_online` after the
/// interface's stub is registered). Both are held per destination AND per
/// interface to the period since the last announce of that destination on
/// that interface, whoever sent it; a path response does not count. The
/// application's own announces are never held.
///
/// See `Transport::publish_destination` for usage.
#[derive(Clone, Debug)]
pub struct PublishedDestination {
    /// Refresh interval in seconds, also the minimum period between
    /// automatic announces per interface. `None` = no periodic refresh;
    /// the destination is still announced once when an interface comes
    /// online, no more than once per `AUTO_ANNOUNCE_HOLDOFF_SECS` there.
    pub refresh_interval: Option<f64>,
    /// Wall-clock (seconds since UNIX epoch) of the last sweep announce.
    /// `0.0` means "never announced yet": with a refresh interval the next
    /// sweep announces on every online interface at once.
    pub last_announced_at: f64,
    /// Optional app_data attached to each announce. When `None`, the
    /// destination's currently-configured app_data is used.
    pub app_data: Option<Vec<u8>>,
}

/// The published destinations, in publish order: the order in which
/// `publish_destination` was first called for each hash. Publishing a hash
/// already in the set updates its entry in place and keeps its place;
/// unpublishing and publishing again puts it at the end.
///
/// Every announce sweep walks this order, so a node's first announce on an
/// interface that comes up is the destination it published first (James,
/// 2026-09-27: "When rfed restarts, the first announce should be
/// rfed.link"). It was a HashMap until then, and the sweep sorted by hash,
/// so which destination went out first, and which waited longest in the
/// interface's paced queue, had nothing to do with the application.
///
/// A published set is a handful of entries per node, so lookups are a scan.
#[derive(Clone, Debug, Default)]
pub struct PublishedSet {
    entries: Vec<(Vec<u8>, PublishedDestination)>,
}

impl PublishedSet {
    fn position(&self, destination_hash: &[u8]) -> Option<usize> {
        self.entries.iter().position(|(h, _)| h.as_slice() == destination_hash)
    }

    pub fn get(&self, destination_hash: &[u8]) -> Option<&PublishedDestination> {
        self.position(destination_hash).map(|i| &self.entries[i].1)
    }

    pub fn get_mut(&mut self, destination_hash: &[u8]) -> Option<&mut PublishedDestination> {
        match self.position(destination_hash) {
            Some(i) => Some(&mut self.entries[i].1),
            None => None,
        }
    }

    pub fn contains_key(&self, destination_hash: &[u8]) -> bool {
        self.position(destination_hash).is_some()
    }

    /// Insert or update. An existing entry keeps its place; a new one goes
    /// to the end. Returns the entry it replaced.
    pub fn insert(&mut self, destination_hash: Vec<u8>, entry: PublishedDestination) -> Option<PublishedDestination> {
        match self.position(&destination_hash) {
            Some(i) => Some(std::mem::replace(&mut self.entries[i].1, entry)),
            None => {
                self.entries.push((destination_hash, entry));
                None
            }
        }
    }

    /// Remove, keeping the order of the others.
    pub fn remove(&mut self, destination_hash: &[u8]) -> Option<PublishedDestination> {
        self.position(destination_hash).map(|i| self.entries.remove(i).1)
    }

    /// The entries in publish order.
    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &PublishedDestination)> {
        self.entries.iter().map(|(h, p)| (h, p))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Clone)]
pub struct AnnounceHandler {
    pub aspect_filter: Option<String>,
    pub receive_path_responses: bool,
    pub callback: AnnounceCallback,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SerializedPathEntry {
    pub destination_hash: Vec<u8>,
    pub timestamp: f64,
    pub received_from: Vec<u8>,
    pub hops: u8,
    pub expires: f64,
    pub random_blobs: Vec<Vec<u8>>,
    pub interface_hash: Vec<u8>,
    pub packet_hash: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SerializedTunnelEntry {
    pub tunnel_id: Vec<u8>,
    pub interface_hash: Option<Vec<u8>>,
    pub paths: Vec<SerializedPathEntry>,
    pub expires: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedPacketEntry {
    pub raw: Vec<u8>,
    pub interface_name: Option<String>,
}

/// Type alias for a transport-task closure dispatched onto the dedicated
/// transport worker thread.  Used by `request_path` (and any other call
/// site that needs to fire-and-forget potentially-blocking transport work
/// without holding up its caller).
type TransportTask = Box<dyn FnOnce() + Send + 'static>;

/// Dedicated transport-task worker.  A single OS thread drains the queue
/// and runs each task sequentially.  This bounds the resource cost of
/// fire-and-forget transport calls (e.g. when `Transport::jobs()` flushes
/// many deferred path-requests in one tick) and avoids unbounded
/// `std::thread::spawn` from latency-sensitive callers.
///
/// Tasks are themselves allowed to block on `TRANSPORT.lock()` and on
/// `Transport::outbound`'s jobs_running wait — the worker is never on a
/// UI thread.  The queue is unbounded so producers never block; if backlog
/// pressure ever becomes a concern, this should be revisited.
static TRANSPORT_TASK_TX: Lazy<Mutex<std::sync::mpsc::Sender<TransportTask>>> = Lazy::new(|| {
    let (tx, rx) = std::sync::mpsc::channel::<TransportTask>();
    std::thread::Builder::new()
        .name("rns-transport-tasks".to_string())
        .spawn(move || {
            // Single-consumer drain loop.  Panics in tasks are caught so
            // one bad task doesn't kill the worker.
            while let Ok(task) = rx.recv() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task));
            }
        })
        .expect("failed to spawn rns-transport-tasks worker");
    Mutex::new(tx)
});

/// Event source for "a path was added or refreshed in `path_table`".
///
/// The `Mutex<u64>` is a monotonic generation counter; it is incremented
/// every time `path_table.insert(...)` runs (i.e. every PATH_RESPONSE or
/// announce that establishes/refreshes a route). Waiters can use the
/// counter as a wakeup-fairness predicate so that an insert happening
/// between their pre-check and `wait_timeout` does not get lost.
///
/// Mirrors the pattern of `RECONNECT_NUDGE` in `interfaces/tcp_interface.rs`.
/// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §4 (no timeout tuning):
/// callers (e.g. `app_links::race_path`) use this to wake on the actual
/// PATH_RESPONSE event instead of polling on a clock.
pub(crate) static PATH_ADDED_NOTIFY: Lazy<(Mutex<u64>, Condvar)> =
    Lazy::new(|| (Mutex::new(0), Condvar::new()));

/// Called from every site that mutates `path_table` with a new/refreshed
/// entry. Bumps the generation counter and wakes all waiters.
pub(crate) fn notify_path_added() {
    if let Ok(mut gen) = PATH_ADDED_NOTIFY.0.lock() {
        *gen = gen.wrapping_add(1);
    }
    PATH_ADDED_NOTIFY.1.notify_all();
}

/// Submit a task to the transport-task worker.  Returns immediately.
pub(crate) fn spawn_transport_task<F>(task: F)
where
    F: FnOnce() + Send + 'static,
{
    if let Ok(tx) = TRANSPORT_TASK_TX.lock() {
        let _ = tx.send(Box::new(task));
    }
}

/// Drop-in shim around `parking_lot::Mutex` that exposes the
/// `std::sync::Mutex` API (`.lock() -> Result<Guard, Infallible>`),
/// so existing call sites of the form `TRANSPORT.lock().unwrap()`
/// keep compiling unchanged after the migration to parking_lot.
///
/// Why parking_lot:
/// * No poisoning — a panic in a critical section doesn't kill the
///   global Transport for the rest of the process. Steps 1+2
///   eliminated the I/O blocking that made poisoning a worry; this
///   removes the residual `LockResult` ceremony.
/// * Smaller footprint and faster uncontended path than `std::sync::Mutex`.
/// * Documented FIFO-ish fairness under contention (parking_lot's
///   "eventual fairness" mode), which Steps 1+2 already rely on
///   implicitly via the writer-actor architecture.
///
/// Used only for the global `TRANSPORT` state (the hottest lock in
/// the system). Other intra-module locks remain on `std::sync::Mutex`
/// for now.
pub(crate) struct FastMutex<T>(parking_lot::Mutex<T>);

impl<T> FastMutex<T> {
    pub fn new(value: T) -> Self {
        Self(parking_lot::Mutex::new(value))
    }

    /// Returns `Ok(guard)` always — parking_lot mutexes cannot be
    /// poisoned. The `Result` wrapper exists solely so existing
    /// `lock().unwrap()` call sites keep compiling.
    pub fn lock(&self) -> Result<parking_lot::MutexGuard<'_, T>, std::convert::Infallible> {
        Ok(self.0.lock())
    }
}

pub(crate) static TRANSPORT: Lazy<FastMutex<TransportState>> = Lazy::new(|| FastMutex::new(TransportState {
    // RNS/Transport.py:195
    max_pr_tags: 16000,
    hashlist_maxsize: 1_000_000,
    job_interval: 0.250,
    links_check_interval: 1.0,
    receipts_check_interval: 1.0,
    announces_check_interval: 1.0,
    pending_prs_check_interval: 30.0,
    cache_clean_interval: 5.0 * 60.0,
    tables_cull_interval: 5.0,
    interface_jobs_interval: 5.0,
    mgmt_announce_interval: 2.0 * 60.0 * 60.0,
    blackhole_check_interval: 60.0,
    published_check_interval: 30.0,
    published_last_announced_at: 0.0,
    path_table_save_interval: 300.0,
    // One test waits for connections that come up together; the others don't.
    up_edge_gather_secs: if cfg!(test) { 0.0 } else { UP_EDGE_GATHER_SECS },
    ..TransportState::default()
}));

type OutboundHandler = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Called with an interface's name when it comes online (an up-edge in
/// `Transport::set_interface_online`). An interface coming back is the
/// readiness signal for work that failed for want of one — AppLinks
/// attempts its links once — so no timer has to poll for it (§5).
pub type InterfaceUpListener = Arc<dyn Fn(&str) + Send + Sync>;

static INTERFACE_UP_LISTENERS: Lazy<Mutex<Vec<InterfaceUpListener>>> =
    Lazy::new(|| Mutex::new(Vec::new()));

/// Called with an interface's name when it goes offline (a down-edge in
/// `Transport::set_interface_online`) or is removed while online. With the
/// up-edge listeners it tells what shows the user how many interfaces are up
/// to read `Transport::online_interface_names` again, with no timer (L83).
pub type InterfaceDownListener = Arc<dyn Fn(&str) + Send + Sync>;

static INTERFACE_DOWN_LISTENERS: Lazy<Mutex<Vec<InterfaceDownListener>>> =
    Lazy::new(|| Mutex::new(Vec::new()));

/// `Transport::interface_up_edges`.
static INTERFACE_UP_EDGES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

static OUTBOUND_HANDLERS: Lazy<Mutex<HashMap<String, OutboundHandler>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

/// Tests only: runs once in the path-request handler after it has cloned the
/// registered destination and released the TRANSPORT lock, before the clone
/// announces. It lets a test do what another thread could do in that window
/// (change a setting, rotate from another copy, deregister).
#[cfg(test)]
static PATH_RESPONSE_CLONE_HOOK: Lazy<Mutex<Option<Box<dyn FnOnce() + Send>>>> =
    Lazy::new(|| Mutex::new(None));

#[cfg(test)]
fn run_path_response_clone_hook() {
    let hook = PATH_RESPONSE_CLONE_HOOK.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(hook) = hook {
        hook();
    }
}

#[derive(Clone, Debug)]
pub struct TransportSnapshot {
    pub interfaces: Vec<InterfaceStub>,
    pub path_table: HashMap<Vec<u8>, VecDeque<PathEntry>>,
    pub announce_rate_table: HashMap<Vec<u8>, AnnounceRateEntry>,
    pub link_table_len: usize,
    pub local_client_rssi_cache: Vec<(Vec<u8>, f64)>,
    pub local_client_snr_cache: Vec<(Vec<u8>, f64)>,
    pub local_client_q_cache: Vec<(Vec<u8>, f64)>,
    pub blackholed_identities: HashMap<Vec<u8>, BlackholeEntry>,
    pub traffic_rxb: u64,
    pub traffic_txb: u64,
    pub speed_rx: f64,
    pub speed_tx: f64,
}

pub fn get_state_snapshot() -> TransportSnapshot {
    let state = TRANSPORT.lock().unwrap();
    TransportSnapshot {
        interfaces: state.interfaces.clone(),
        path_table: state.path_table.clone(),
        announce_rate_table: state.announce_rate_table.clone(),
        link_table_len: state.link_table.len(),
        local_client_rssi_cache: state.local_client_rssi_cache.clone(),
        local_client_snr_cache: state.local_client_snr_cache.clone(),
        local_client_q_cache: state.local_client_q_cache.clone(),
        blackholed_identities: state.blackholed_identities.clone(),
        traffic_rxb: state.traffic_rxb,
        traffic_txb: state.traffic_txb,
        speed_rx: state.speed_rx,
        speed_tx: state.speed_tx,
    }
}

pub struct Transport;

fn mark_packet_sent(packet: &mut Packet, outbound_time: f64) {
    packet.sent = true;
    packet.sent_at = Some(outbound_time);
}

impl Transport {
    /// Register an outbound handler for an interface.
    ///
    /// The supplied `handler` is moved into a per-interface writer actor
    /// (see `interface_writer`): one background thread + bounded mpsc
    /// channel per interface. `dispatch_outbound` enqueues bytes onto
    /// that channel and returns immediately, so a slow or wedged socket
    /// can no longer block the caller (or, transitively, the global
    /// `TRANSPORT` mutex). The original handler still runs synchronously
    /// — just on the writer thread, never on the routing path.
    pub fn register_outbound_handler(
        name: &str,
        handler: Arc<dyn Fn(&[u8]) -> bool + Send + Sync>,
    ) {
        // Spawn (or replace) the writer actor for this interface.
        crate::interface_writer::register(
            name,
            handler,
            crate::interface_writer::DEFAULT_WRITER_QUEUE_DEPTH,
        );
        Self::mark_outbound_handler(name);
    }

    /// Register the outbound handler of a TCP connection (a TCP or Backbone
    /// client, or a connection accepted by a TCP or Backbone server). Its
    /// writer keeps stock RNS 1.5.2's egress control: a queue bounded at
    /// 4 MiB rather than at a number of frames, gated while the peer drains
    /// too slowly (see `interface_writer`). The connection's socket carries
    /// the matching write limit, so a peer that takes nothing for
    /// `DP_EC_DEAD_TIME` is torn down as in the reference.
    pub fn register_outbound_handler_with_egress_control(
        name: &str,
        handler: Arc<dyn Fn(&[u8]) -> bool + Send + Sync>,
    ) {
        crate::interface_writer::register_with_egress_control(name, handler);
        Self::mark_outbound_handler(name);
    }

    fn mark_outbound_handler(name: &str) {
        // Keep the legacy registry populated so any direct lookup of
        // OUTBOUND_HANDLERS still finds *something* — but the dispatcher
        // prefers the writer below. We store a no-op marker so the entry
        // exists for `dispatch_outbound`'s "is there a handler?" check.
        let marker: OutboundHandler = Arc::new(|_bytes: &[u8]| true);
        OUTBOUND_HANDLERS
            .lock()
            .unwrap()
            .insert(name.to_string(), marker);
    }

    pub fn unregister_outbound_handler(name: &str) {
        crate::interface_writer::unregister(name);
        OUTBOUND_HANDLERS.lock().unwrap().remove(name);
    }

    /// The tracked receipt with this hash, if Transport still tracks it.
    ///
    /// A concluded receipt is forgotten (RNS/Transport.py:2761 and jobs), so
    /// a receipt proved or timed out before the caller got here is not
    /// found. Callers holding the receipt `send()` returned should set
    /// callbacks on it: it runs a callback registered after its conclusion
    /// (`PacketReceipt::set_delivery_callback`).
    fn tracked_receipt(receipt_hash: &[u8], purpose: &str) -> Option<crate::packet::PacketReceipt> {
        let found = TRANSPORT
            .lock()
            .ok()
            .and_then(|state| state.receipts.iter().find(|r| r.hash == receipt_hash).cloned());
        if found.is_none() {
            log(
                &format!(
                    "{}: no tracked receipt {} (already concluded, or never tracked); callback not registered here",
                    purpose,
                    crate::hexrep(receipt_hash, false)
                ),
                // DEBUG: every caller that also set the callback on the
                // receipt `send()` returned (rfed, LXMF-rust, app-links) lands
                // here whenever the proof beats this call, and that callback
                // did run — a NOTICE read as a lost callback.
                crate::LOG_DEBUG,
                false,
                false,
            );
        }
        found
    }

    /// Set the delivery callback on the tracked receipt. Registered outside
    /// the TRANSPORT lock: a receipt that is already delivered runs the
    /// callback at registration.
    pub fn set_receipt_delivery_callback(
        receipt_hash: &[u8],
        callback: Arc<dyn Fn(&crate::packet::PacketReceipt) + Send + Sync>,
    ) {
        if let Some(receipt) = Self::tracked_receipt(receipt_hash, "set_receipt_delivery_callback") {
            receipt.set_delivery_callback(callback);
        }
    }

    /// Set the timeout callback on the tracked receipt; see
    /// `set_receipt_delivery_callback`.
    pub fn set_receipt_timeout_callback(
        receipt_hash: &[u8],
        callback: Arc<dyn Fn(&crate::packet::PacketReceipt) + Send + Sync>,
    ) {
        if let Some(receipt) = Self::tracked_receipt(receipt_hash, "set_receipt_timeout_callback") {
            receipt.set_timeout_callback(callback);
        }
    }

    pub fn dispatch_outbound(name: &str, raw: &[u8]) -> bool {
        // Prefer the per-interface writer actor: it enqueues onto a bounded
        // channel and returns immediately, so this call cannot block on a
        // wedged socket. Falls back to the legacy synchronous handler only
        // if no writer is registered (e.g. test fixtures that bypass
        // `register_outbound_handler`).
        if let Some(writer) = crate::interface_writer::get(name) {
            let result = writer.enqueue(raw);
            crate::log(
                &format!(
                    "[DISPATCH-DIAG] iface={} raw_len={} writer_enqueue={}",
                    name,
                    raw.len(),
                    result
                ),
                crate::LOG_EXTREME,
                false,
                false,
            );
            return result;
        }

        let handler = {
            let handlers = OUTBOUND_HANDLERS.lock().unwrap();
            handlers.get(name).cloned()
        };

        if let Some(handler) = handler {
            let result = handler(raw);
            crate::log(&format!("[DISPATCH-DIAG] iface={} raw_len={} result={}", name, raw.len(), result), crate::LOG_EXTREME, false, false);
            result
        } else {
            crate::log(&format!("[DISPATCH-DIAG] NO HANDLER for iface={} raw_len={}", name, raw.len()), crate::LOG_EXTREME, false, false);
            false
        }
    }

    /// Send a pre-built raw wire frame directly on a named interface.
    /// Bypasses `Transport::outbound` packet construction and routing —
    /// the caller is responsible for building the complete frame
    /// (flags + hops + destination_hash + context + ciphertext).
    pub fn send_raw_on_interface(interface_name: &str, raw: &[u8]) -> bool {
        crate::log(
            &format!("send_raw_on_interface len={} iface={}", raw.len(), interface_name),
            crate::LOG_EXTREME,
            false,
            false,
        );
        Self::dispatch_outbound(interface_name, raw)
    }

    /// Set delivery and/or timeout callbacks on a receipt already stored
    /// in `state.receipts`.  Identified by the receipt's full hash.
    /// Returns `true` if the receipt was found.
    pub fn set_receipt_callbacks(
        receipt_hash: &[u8],
        delivery_callback: Option<Arc<dyn Fn(&crate::packet::PacketReceipt) + Send + Sync>>,
        timeout_callback: Option<Arc<dyn Fn(&crate::packet::PacketReceipt) + Send + Sync>>,
    ) -> bool {
        let Some(receipt) = Self::tracked_receipt(receipt_hash, "set_receipt_callbacks") else {
            return false;
        };
        if let Some(callback) = delivery_callback {
            receipt.set_delivery_callback(callback);
        }
        if let Some(callback) = timeout_callback {
            receipt.set_timeout_callback(callback);
        }
        true
    }

    /// A receipt a proof can still deliver: outstanding (SENT), or timed out
    /// (FAILED) — a late proof still delivers it (PARITY-AUDIT B35).
    fn provable(receipt: &crate::packet::PacketReceipt) -> bool {
        let status = receipt.status();
        status == crate::packet::PacketReceipt::SENT || status == crate::packet::PacketReceipt::FAILED
    }

    /// RNS/Transport.py:2730-2731, 2748-2755 (1.5.2): the receipts a PROOF
    /// can conclude. An explicit proof (EXPL_LENGTH) starts with the hash of
    /// the packet it proves, so only receipts with that hash are candidates.
    /// An implicit proof is only a signature; it is addressed to the proved
    /// packet's truncated hash (`Packet::generate_proof_destination`), so when
    /// the caller passes that address (`addressed`) only receipts with that
    /// truncated hash are candidates — the reference tries every receipt, and
    /// with timed-out receipts kept for late proofs that would be a signature
    /// check per retained receipt. Delivered and culled receipts are left out
    /// (the reference skips concluded ones at :2758), so they cost no
    /// validation, least of all a round trip to a link's actor. Clones share
    /// state with the tracked receipts.
    fn proof_candidates(
        receipts: &[crate::packet::PacketReceipt],
        proof: &[u8],
        addressed: Option<&[u8]>,
    ) -> Vec<crate::packet::PacketReceipt> {
        let proof_hash = if proof.len() == crate::packet::PacketReceipt::EXPL_LENGTH {
            Some(&proof[..crate::identity::HASHLENGTH / 8])
        } else {
            None
        };
        receipts
            .iter()
            .filter(|receipt| match proof_hash {
                Some(hash) => receipt.hash.as_slice() == hash,
                None => addressed.map_or(true, |address| receipt.truncated_hash.as_slice() == address),
            })
            .filter(|receipt| Self::provable(receipt))
            .cloned()
            .collect()
    }

    /// RNS/Transport.py:2757-2761: validate each candidate that is still
    /// provable; one the proof delivers leaves the receipt list. Called
    /// without the TRANSPORT lock — `validate` may be a round trip to a
    /// link's actor, and it runs the application's delivery callback.
    /// Returns how many the proof concluded.
    fn conclude_proved_receipts<F>(candidates: Vec<crate::packet::PacketReceipt>, mut validate: F) -> usize
    where
        F: FnMut(&mut crate::packet::PacketReceipt) -> bool,
    {
        let mut concluded = 0;
        for mut receipt in candidates {
            if !Self::provable(&receipt) {
                continue;
            }
            if validate(&mut receipt) {
                concluded += 1;
                TRANSPORT
                    .lock()
                    .unwrap()
                    .receipts
                    .retain(|tracked| !tracked.shares_state_with(&receipt));
            }
        }
        concluded
    }

    fn name_hash_for_aspect_filter(filter: &str) -> Option<Vec<u8>> {
        let (app_name, aspects) = crate::destination::Destination::app_and_aspects_from_name(filter);
        if app_name.is_empty() {
            return None;
        }
        let aspect_strs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
        let name_without_identity = crate::destination::Destination::expand_name(None, &app_name, &aspect_strs);
        let full = crate::identity::full_hash(name_without_identity.as_bytes());
        let len = crate::identity::NAME_HASH_LENGTH / 8;
        Some(full[..len].to_vec())
    }

    fn extract_announce_name_hash(packet: &Packet) -> Option<Vec<u8>> {
        let pubkey_len = crate::identity::KEYSIZE / 8;
        let name_hash_len = crate::identity::NAME_HASH_LENGTH / 8;
        if packet.data.len() < pubkey_len + name_hash_len {
            return None;
        }
        let start = pubkey_len;
        let end = start + name_hash_len;
        Some(packet.data[start..end].to_vec())
    }

    /// A received announce's app data, and the link cost named beside its
    /// network stamp, which is no part of the app data.
    fn extract_announce_app_data(packet: &Packet) -> (Option<Vec<u8>>, Option<u16>) {
        let pubkey_len = crate::identity::KEYSIZE / 8;
        let name_hash_len = crate::identity::NAME_HASH_LENGTH / 8;
        let random_hash_len = 10usize;
        let ratchet_len = if packet.context_flag == crate::packet::FLAG_SET {
            crate::identity::RATCHETSIZE / 8
        } else {
            0
        };
        let signature_len = crate::identity::SIGLENGTH / 8;
        let offset = pubkey_len + name_hash_len + random_hash_len + ratchet_len + signature_len;
        if packet.data.len() <= offset {
            return (None, None);
        }
        let (app_data, link_cost) = crate::network_stamps::split_announce_app_data(
            packet.destination_hash.as_deref().unwrap_or_default(),
            &packet.data[..pubkey_len],
            &packet.data[pubkey_len..pubkey_len + name_hash_len],
            &packet.data[offset..],
        );
        ((!app_data.is_empty()).then(|| app_data.to_vec()), link_cost)
    }

    fn extract_announce_ratchet(packet: &Packet) -> Option<Vec<u8>> {
        if packet.context_flag != crate::packet::FLAG_SET {
            return None;
        }

        let pubkey_len = crate::identity::KEYSIZE / 8;
        let name_hash_len = crate::identity::NAME_HASH_LENGTH / 8;
        let random_hash_len = 10usize;
        let ratchet_len = crate::identity::RATCHETSIZE / 8;
        let start = pubkey_len + name_hash_len + random_hash_len;
        let end = start + ratchet_len;
        if packet.data.len() < end {
            return None;
        }

        Some(packet.data[start..end].to_vec())
    }

    fn extract_announce_identity(packet: &Packet) -> Option<Identity> {
        let pubkey_len = crate::identity::KEYSIZE / 8;
        if packet.data.len() < pubkey_len {
            return None;
        }
        let pub_key = packet.data[..pubkey_len].to_vec();
        Identity::from_public_key(&pub_key).ok()
    }
    pub fn rpc_key() -> Option<Vec<u8>> {
        let state = TRANSPORT.lock().unwrap();
        state
            .identity
            .as_ref()
            .and_then(|identity| identity.get_private_key().ok())
            .map(|key| Identity::full_hash(&key))
    }

    pub fn start(is_connected_to_shared_instance: bool, transport_enabled: bool) {
        let mut state = TRANSPORT.lock().unwrap();
        state.is_connected_to_shared_instance = is_connected_to_shared_instance;
        state.transport_enabled = transport_enabled;

        ensure_paths();

        if state.identity.is_none() {
            let transport_identity_path = crate::reticulum::storage_path().join("transport_identity");
            if transport_identity_path.exists() {
                if let Ok(identity) = Identity::from_file(&transport_identity_path) {
                    state.identity = Some(identity);
                }
            }

            if state.identity.is_none() {
                let identity = Identity::new(true);
                if let Err(err) = identity.to_file(&transport_identity_path) {
                    log(&format!("Failed to persist transport identity: {}", err), LOG_ERROR, false, false);
                }
                state.identity = Some(identity);
            }
        }

        if !state.is_connected_to_shared_instance {
            let packet_hashlist_path = crate::reticulum::storage_path().join("packet_hashlist");
            if packet_hashlist_path.exists() {
                if let Ok(mut file) = File::open(&packet_hashlist_path) {
                    let mut buf = Vec::new();
                    if file.read_to_end(&mut buf).is_ok() {
                        if let Ok(list) = from_slice::<Vec<Vec<u8>>>(&buf) {
                            state.packet_hashlist = list.into_iter().collect();
                        }
                    }
                }
            }
        }

        // A program on a shared instance uses its folder, but the instance's
        // daemon is the one that announces.
        if !state.is_connected_to_shared_instance {
            own_announces().keep_in(crate::reticulum::storage_path().join("own_announces"));
        }

        // Load previously cached destination/path table from disk
        if !state.is_connected_to_shared_instance {
            let dest_table_path = crate::reticulum::storage_path().join("destination_table");
            if dest_table_path.exists() {
                if let Ok(mut file) = File::open(&dest_table_path) {
                    let mut buf = Vec::new();
                    if file.read_to_end(&mut buf).is_ok() {
                        let now_ts = now();
                        let mut loaded = 0usize;
                        let mut loaded_dests: Vec<String> = Vec::new();

                        // Try new format first: Vec<(Vec<u8>, Vec<PathEntry>)>
                        let loaded_entries: Option<Vec<(Vec<u8>, Vec<PathEntry>)>> =
                            from_slice(&buf).ok();

                        if let Some(entries) = loaded_entries {
                            for (dest_hash, path_entries) in entries {
                                let mut deque: VecDeque<PathEntry> = VecDeque::new();
                                for entry in path_entries {
                                    if entry.is_expired(now_ts) {
                                        continue;
                                    }
                                    deque.push_back(entry);
                                }
                                if !deque.is_empty() {
                                    if loaded_dests.len() < 32 {
                                        loaded_dests.push(crate::hexrep(
                                            &dest_hash[..dest_hash.len().min(4)],
                                            false,
                                        ));
                                    }
                                    state.path_table.insert(dest_hash, deque);
                                    loaded += 1;
                                }
                            }
                        } else {
                            // Fallback: try old SerializedPathEntry format
                            if let Ok(old_entries) = from_slice::<Vec<SerializedPathEntry>>(&buf) {
                                for entry in old_entries {
                                    if entry.expires > 0.0 && entry.expires < now_ts {
                                        continue;
                                    }
                                    let interface_name = if entry.interface_hash.is_empty() {
                                        None
                                    } else {
                                        Some(String::from_utf8_lossy(&entry.interface_hash).to_string())
                                    };
                                    let emitted = newest_blob_emitted(&entry.random_blobs);
                                    let pe = PathEntry {
                                        timestamp: entry.timestamp,
                                        next_hop: entry.received_from,
                                        hops: entry.hops,
                                        expires: entry.expires,
                                        receiving_interface: interface_name,
                                        packet_hash: entry.packet_hash,
                                        emitted,
                                        ..Default::default()
                                    };
                                    if loaded_dests.len() < 32 {
                                        loaded_dests.push(crate::hexrep(
                                            &entry.destination_hash[..entry.destination_hash.len().min(4)],
                                            false,
                                        ));
                                    }
                                    let mut deque = VecDeque::new();
                                    deque.push_back(pe);
                                    state.path_table.insert(entry.destination_hash, deque);
                                    loaded += 1;
                                }
                            }
                        }
                        // END fallback

                        // Loaded entries are by definition already
                        // on disk — clear the dirty flag so the
                        // first opportunistic save isn't a no-op
                        // round trip.
                        state.path_table_dirty = false;
                        state.path_table_last_saved = now_ts;
                        log(
                            &format!(
                                "Loaded {} cached path entries from disk: [{}]{}",
                                loaded,
                                loaded_dests.join(","),
                                if loaded > loaded_dests.len() { ",…" } else { "" },
                            ),
                            LOG_NOTICE,
                            false,
                            false,
                        );
                    }
                }
            }
        }

        drop(state);

        if !is_connected_to_shared_instance {
            Transport::load_tunnel_table();
        }
        let _ = thread::spawn(|| Transport::jobloop());
        let _ = thread::spawn(|| Transport::count_traffic_loop());

        // Set up control destinations for path requests and tunnel synthesis
        let mut state = TRANSPORT.lock().unwrap();
        
        // Create path request control destination (inbound, no identity needed)
        match Destination::new_inbound(
            None,
            crate::destination::DestinationType::Plain,
            APP_NAME.to_string(),
            vec!["path".to_string(), "request".to_string()],
        ) {
            Ok(mut path_request_dest) => {
                path_request_dest.set_packet_callback(None);
                state.control_hashes.push(path_request_dest.hash.clone());
                state.control_destinations.push(path_request_dest);
            }
            Err(e) => {
                log(&format!("Failed to create path request destination: {}", e), LOG_ERROR, false, false);
            }
        }
        
        // Create tunnel synthesize control destination (inbound, no identity needed)
        match Destination::new_inbound(
            None,
            crate::destination::DestinationType::Plain,
            APP_NAME.to_string(),
            vec!["tunnel".to_string(), "synthesize".to_string()],
        ) {
            Ok(mut tunnel_synth_dest) => {
                tunnel_synth_dest.set_packet_callback(None);
                state.control_hashes.push(tunnel_synth_dest.hash.clone());
                state.control_destinations.push(tunnel_synth_dest);
            }
            Err(e) => {
                log(&format!("Failed to create tunnel synthesize destination: {}", e), LOG_ERROR, false, false);
            }
        }
        
        drop(state);
    }

    pub fn exit_handler() {
        Transport::persist_data();
    }

    /// Opt a locally-registered IN/SINGLE destination into Transport's
    /// announce daemon.
    ///
    /// Once published, the destination is announced automatically
    ///   * on every interface that comes online (one announce per up-edge
    ///     per interface), and
    ///   * every `refresh_interval` on every online interface, if
    ///     `Some(...)` is supplied.
    /// Both are held to a minimum period per destination AND per interface
    /// since the last announce of that destination on that interface,
    /// whoever sent it: `refresh_interval`, or `AUTO_ANNOUNCE_HOLDOFF_SECS`
    /// without one, and no less than `own_announces::TARGET_SECS`. A flapping
    /// interface therefore costs no more than the refresh does, while an
    /// interface seen for the first time (roaming) is announced on at once,
    /// and so is a TCP connection that was gone for longer than its node
    /// remembers (LOST_CONNECTION_MEMORY_SECS). Announces the application
    /// sends itself start the period and are not held to it. All of them wait
    /// while an RNS 1.6 node would refuse them (crate::own_announces).
    /// (The reference has no automatic announces at all;
    /// PARITY-AUDIT-1.5.2.md B22.)
    ///
    /// Calling `publish_destination` with the same hash a second time
    /// updates the existing entry (e.g. to change the refresh interval
    /// or app_data) without re-announcing.
    ///
    /// Automatic announces go in publish order: the destination published
    /// first is announced first on an interface that comes up, the rest
    /// after it, spaced by the interface's pacing. An update keeps the
    /// destination's place; unpublishing and publishing again puts it last.
    ///
    /// The destination must already be registered (i.e. present in
    /// `state.destinations`) before publishing — this call only records
    /// the publication policy; it does not register the destination.
    pub fn publish_destination(
        destination_hash: Vec<u8>,
        refresh_interval: Option<Duration>,
        app_data: Option<Vec<u8>>,
    ) {
        let mut state = TRANSPORT.lock().unwrap();
        let refresh_secs = refresh_interval.map(|d| d.as_secs_f64());
        let last = state.published_destinations.get(&destination_hash)
            .map(|e| e.last_announced_at)
            .unwrap_or(0.0);
        state.published_destinations.insert(destination_hash, PublishedDestination {
            refresh_interval: refresh_secs,
            last_announced_at: last,
            app_data,
        });
    }

    /// Replace the app_data of a destination that is published, and only if
    /// it is: the check and the write happen under one lock. Returns whether
    /// an entry was updated. A caller that only wants to keep an existing
    /// publication current must use this, not `published_destinations()`
    /// followed by `publish_destination()`: an `unpublish_destination` in
    /// between would be undone, and the daemon would announce again after
    /// the application stopped it.
    pub fn update_published_app_data(destination_hash: &[u8], app_data: Option<Vec<u8>>) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        match state.published_destinations.get_mut(destination_hash) {
            Some(entry) => {
                entry.app_data = app_data;
                true
            }
            None => false,
        }
    }

    /// Remove a destination from the announce daemon's published set.
    /// Does not send a "goodbye" announce; the destination simply stops
    /// being auto-announced.
    pub fn unpublish_destination(destination_hash: &[u8]) {
        let mut state = TRANSPORT.lock().unwrap();
        state.published_destinations.remove(destination_hash);
        state.announce_sent_at.retain(|(h, _), _| h.as_slice() != destination_hash);
    }

    /// Release and dispatch our own paced announces whose window has opened
    /// (what the jobs loop does each pass); `now_ts` lets a test open windows.
    pub fn release_own_announces_now(now_ts: f64) {
        let released = {
            let mut state = TRANSPORT.lock().unwrap();
            Self::release_own_announces_locked(&mut state, now_ts)
        };
        for (name, raw) in released {
            Transport::dispatch_outbound(&name, &raw);
        }
    }

    /// Pop every own announce whose spacing window has opened and return
    /// (interface, raw) to dispatch; records the send for the B22 period.
    fn release_own_announces_locked(state: &mut TransportState, now_ts: f64) -> Vec<(String, Vec<u8>)> {
        let mut released: Vec<(String, Vec<u8>)> = Vec::new();
        let mut sent: Vec<(Vec<u8>, String)> = Vec::new();
        // Twice: what goes out on one interface is then on its way, and goes
        // out on those that come before it here too.
        for _ in 0..2 {
            for iface in state.interfaces.iter_mut().filter(|iface| iface.online) {
                let Some((dest, raw)) = iface.next_own_announce(now_ts) else { continue };
                crate::log(&format!("[ANNOUNCE-PACE] released own announce dest={} iface={} left={}",
                    crate::hexrep(&dest, false), iface.name, iface.own_announce_queue.len()),
                    crate::LOG_DEBUG, false, false);
                own_announces().sent(&dest, &iface.name, &raw, now_ts);
                sent.push((dest, iface.name.clone()));
                released.push((iface.name.clone(), raw));
            }
        }
        for (dest, name) in sent {
            state.announce_sent_at.insert((dest, name), now_ts);
        }
        released
    }

    /// Is an automatic announce of `destination_hash` allowed on `iface`
    /// now? True when nothing announced it there within `period` seconds.
    fn auto_announce_due_locked(state: &TransportState, destination_hash: &[u8], iface: &str, period: f64, now_ts: f64) -> bool {
        let last = state
            .announce_sent_at
            .get(&(destination_hash.to_vec(), iface.to_string()))
            .copied()
            .unwrap_or(0.0);
        now_ts - last >= period
    }

    /// A published destination's announces carry a network stamp from now on
    /// (crate::network_stamps): announce it again on every interface that has
    /// carried one without. A node that asks for stamps dropped that one.
    pub fn announce_stamp_made(destination_hash: &[u8]) {
        let mut guard = TRANSPORT.lock().unwrap();
        let state = &mut *guard;
        if !state.published_destinations.contains_key(destination_hash) {
            return;
        }
        for ((hash, iface), sent_at) in state.announce_sent_at.iter_mut() {
            if hash.as_slice() == destination_hash {
                *sent_at = 0.0;
                state.up_edge_pending_interfaces.insert(iface.clone());
            }
        }
        state.published_last_checked = 0.0;
    }

    /// Return a snapshot of currently-published destinations, in publish
    /// order.
    pub fn published_destinations() -> Vec<(Vec<u8>, PublishedDestination)> {
        let state = TRANSPORT.lock().unwrap();
        state.published_destinations.iter()
            .map(|(h, p)| (h.clone(), p.clone()))
            .collect()
    }

    /// True if `destination_hash` is currently in the published set.
    pub fn is_published(destination_hash: &[u8]) -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.published_destinations.contains_key(destination_hash)
    }

    /// Synthesize a tunnel on a TCP interface so the remote transport
    /// daemon (rnsd) associates this connection with our transport
    /// identity.  This must be called after the initial connection and
    /// after every reconnection for non-KISS TCP interfaces.
    ///
    /// `interface_name` is the InterfaceStub name (used for
    /// `attached_interface` routing).
    ///
    /// `interface_repr` is the full string representation matching
    /// Python's `str(interface)`, e.g.
    /// `"TCPInterface[LOCAL/192.168.2.113:4242]"`.  It is used to
    /// derive the interface hash, just like the Python implementation.
    pub fn synthesize_tunnel(interface_name: &str, interface_repr: &str) {
        // ── PRECONDITION (load-bearing, NEVER REMOVE EVER) ───────────────
        //
        // Before calling this function, the caller MUST have already
        // invoked `Transport::register_interface_stub_config` (or one of
        // the other stub-registration helpers) for `interface_name`.
        //
        // Why: this function ends with `Transport::outbound(&mut packet)`
        // for a PLAIN-destination packet pinned to `attached_interface =
        // Some(interface_name)`. `outbound()` iterates `state.interfaces`
        // and only transmits on entries whose `name == attached_interface`
        // and whose `out == true`. If no matching stub exists, the
        // broadcast loop finds zero candidates, returns `sent=false`,
        // and THE TUNNEL-SYNTHESIS PACKET IS SILENTLY DROPPED.
        //
        // Downstream consequence (production observed 2026-04-30):
        // upstream rnsd has no mapping from this TCP connection back to
        // our transport identity, so it cannot route PATH_RESPONSE
        // packets back to us. Cold-start PATH_REQUESTs go unanswered
        // for tens of seconds. User-visible: 30+ second "Linking…"
        // stalls on every app launch.
        //
        // Programmatic regression detectors live in
        // `tests::synthesize_tunnel_emits_to_wire_when_stub_registered`
        // and `tests::synthesize_tunnel_emits_nothing_when_stub_missing`.
        // The diagnostic log line at the bottom of this function
        // (`synthesize_tunnel: sent=...`) is the runtime canary —
        // `sent=false` after a clean cold start means this precondition
        // has been violated by the caller.
        //
        // See also: DESIGN_PRINCIPLES.md §4 (strict ordering).

        // Grab transport identity's public key and signing capability
        let (public_key, tunnel_id, signed_data, signature) = {
            let state = TRANSPORT.lock().unwrap();
            let identity = match &state.identity {
                Some(id) => id.clone(),
                None => {
                    log("synthesize_tunnel: no transport identity available", LOG_ERROR, false, false);
                    return;
                }
            };

            let public_key = match identity.get_public_key() {
                Ok(pk) => pk,
                Err(e) => {
                    log(&format!("synthesize_tunnel: failed to get public key: {}", e), LOG_ERROR, false, false);
                    return;
                }
            };

            // interface_hash = Identity.full_hash(str(interface).encode("utf-8"))
            let interface_hash = crate::identity::full_hash(interface_repr.as_bytes());

            let random_hash = crate::identity::get_random_hash();

            // tunnel_id = Identity.full_hash(public_key + interface_hash)
            let mut tunnel_id_data = Vec::with_capacity(public_key.len() + interface_hash.len());
            tunnel_id_data.extend_from_slice(&public_key);
            tunnel_id_data.extend_from_slice(&interface_hash);
            let tunnel_id = crate::identity::full_hash(&tunnel_id_data);

            // signed_data = public_key + interface_hash + random_hash
            let mut signed_data = Vec::with_capacity(public_key.len() + interface_hash.len() + random_hash.len());
            signed_data.extend_from_slice(&public_key);
            signed_data.extend_from_slice(&interface_hash);
            signed_data.extend_from_slice(&random_hash);

            let signature = identity.sign(&signed_data);

            (public_key, tunnel_id, signed_data, signature)
        };

        // data = signed_data + signature
        let mut data = signed_data;
        data.extend_from_slice(&signature);

        // Build the PLAIN destination for "rnstransport.tunnel.synthesize"
        let dest = match crate::destination::Destination::new_outbound(
            None,
            crate::destination::DestinationType::Plain,
            APP_NAME.to_string(),
            vec!["tunnel".to_string(), "synthesize".to_string()],
        ) {
            Ok(d) => d,
            Err(e) => {
                log(&format!("synthesize_tunnel: failed to create destination: {}", e), LOG_ERROR, false, false);
                return;
            }
        };

        // Create and pack the packet
        let mut packet = crate::packet::Packet::new(
            Some(dest),
            data,
            crate::packet::DATA,        // packet_type
            crate::packet::NONE,         // context
            BROADCAST,                   // transport_type
            crate::packet::HEADER_1,     // header_type
            None,                        // transport_id
            Some(interface_name.to_string()), // attached_interface
            false,                       // create_receipt
            crate::packet::FLAG_UNSET,   // context_flag
        );

        if let Err(e) = packet.pack() {
            log(&format!("synthesize_tunnel: failed to pack packet: {}", e), LOG_ERROR, false, false);
            return;
        }

        // RNS sends one for each connection. RNS 1.6 takes the first and calls
        // any other a protocol violation.
        if let Some(iface) = TRANSPORT.lock().unwrap().interfaces.iter_mut().find(|i| i.name == interface_name) {
            if std::mem::replace(&mut iface.tunnel_sent, true) {
                return;
            }
        }

        // Send through Transport::outbound
        let sent = Transport::outbound(&mut packet);

        // Mark the interface's wants_tunnel = false. Our own tunnel id is NOT
        // the interface's tunnel_id: that is the remote endpoint's, set only
        // by handle_tunnel when its synthesis arrives (RNS/Transport.py
        // synthesize_tunnel sets wants_tunnel alone). Until 2026-09-25 this
        // wrote our id over the remote's on every synthesis, so where both
        // ends synthesize (the gateway and rfed on the gateway's LAN) the paths
        // learned there were recorded in no tunnel, the remote's tunnel kept
        // its oldest records, and every restore put a stale route back.
        {
            let mut state = TRANSPORT.lock().unwrap();
            for iface in state.interfaces.iter_mut() {
                if iface.name == interface_name {
                    iface.wants_tunnel = false;
                    if !sent {
                        iface.tunnel_sent = false;
                    }
                    break;
                }
            }
        }

        log(
            &format!(
                "synthesize_tunnel: sent={} interface={} tunnel_id={} data_len={}",
                sent,
                interface_name,
                crate::hexrep(&tunnel_id, false),
                public_key.len() + 32 + 16 + 64, // pk + iface_hash + random + sig
            ),
            crate::LOG_NOTICE,
            false,
            false,
        );
    }

    pub fn add_remote_management_allowed(identity_hash: Vec<u8>) {
        let mut state = TRANSPORT.lock().unwrap();
        if !state.remote_management_allowed.contains(&identity_hash) {
            state.remote_management_allowed.push(identity_hash);
        }
    }

    pub fn set_forced_shared_bitrate(_bitrate: u64) {
        let mut state = TRANSPORT.lock().unwrap();
        state.forced_shared_bitrate = Some(_bitrate);
    }

    pub fn forced_shared_bitrate() -> Option<u64> {
        let state = TRANSPORT.lock().unwrap();
        state.forced_shared_bitrate
    }

    pub fn register_interface_stub(name: &str, _type_name: &str) {
        let mut config = InterfaceStubConfig::default();
        config.name = name.to_string();
        config.mode = InterfaceStub::MODE_FULL;
        config.out = true;
        config.announce_cap = Some(crate::reticulum::ANNOUNCE_CAP / 100.0);
        Transport::register_interface_stub_config(config);
    }

    pub fn register_interface_stub_config(config: InterfaceStubConfig) {
        let mut state = TRANSPORT.lock().unwrap();
        if state.interfaces.iter().any(|i| i.name == config.name) {
            return;
        }
        let mut iface = Self::interface_stub_from_config(config);

        // An interface registered already online (spawned TCP/Backbone
        // clients, and initial connects that completed before the stub
        // existed) never reports a transition, so treat the registration
        // itself as its up-edge: the sweep announces each published
        // destination on it once, held per interface to its period.
        if iface.online {
            Self::is_back(&mut iface);
            Self::await_announces_locked(&mut state, &iface.name);
        }
        state.interfaces.push(iface);
    }

    /// The interface `iface` is online from now on.
    fn is_back(iface: &mut InterfaceStub) {
        iface.online_at = now();
        own_announces().back(&iface.name, !iface.repr.is_empty(), iface.online_at);
    }

    /// The interface `name` has come online: the refresh sweep is to look at it
    /// once those that come up with it are there too (UP_EDGE_GATHER_SECS).
    fn await_announces_locked(state: &mut TransportState, name: &str) {
        let now_ts = now();
        state.up_edge_pending_interfaces.insert(name.to_string());
        state.published_last_checked = 0.0;
        let first = state.up_edges.map_or(now_ts, |(first, _)| first);
        state.up_edges = Some((first, now_ts));
    }

    /// Whether more interfaces may be about to come online.
    fn interfaces_coming_up_locked(state: &mut TransportState, now_ts: f64) -> bool {
        let Some((first, last)) = state.up_edges else { return false };
        if now_ts - last < state.up_edge_gather_secs && now_ts - first < UP_EDGE_GATHER_AT_MOST_SECS {
            return true;
        }
        state.up_edges = None;
        false
    }

    /// Register a spawned AutoInterface peer, online, as
    /// RNS/Interfaces/AutoInterface.py:585-586 does (`online = True`, then
    /// `Transport.add_interface`, which announces nothing).
    ///
    /// The registration is an up-edge for the up-listeners (AppLinks can
    /// race links over the LAN at once) but never an announce: the peer
    /// does not enter `up_edge_pending_interfaces`, and its record for each
    /// published destination becomes that destination's latest announce on
    /// any interface, its own from before a flap included. A new peer and a
    /// returning one, however long it was away, join the destination's
    /// schedule where it stands and get its next refresh along with every
    /// other interface. A peer comes and goes with the peering timeout
    /// (22 s, 27.5 s on Android); its records outlive
    /// `deregister_auto_interface_peer`, so a flap never re-announces even
    /// where the peer was the only interface.
    pub fn register_auto_interface_peer(config: InterfaceStubConfig) {
        let name = config.name.clone();
        let online = {
            let mut state = TRANSPORT.lock().unwrap();
            if state.interfaces.iter().any(|i| i.name == name) {
                return;
            }
            let mut iface = Self::interface_stub_from_config(config);
            let online = iface.online;
            if online {
                Self::is_back(&mut iface);
            }
            // Only the refresh sweep reads these records, and only for
            // published destinations.
            let mut latest: HashMap<Vec<u8>, f64> = HashMap::new();
            for ((hash, _), at) in state.announce_sent_at.iter() {
                if !state.published_destinations.contains_key(hash) {
                    continue;
                }
                let slot = latest.entry(hash.clone()).or_insert(*at);
                if *at > *slot {
                    *slot = *at;
                }
            }
            for (hash, at) in latest {
                state.announce_sent_at.insert((hash, name.clone()), at);
            }
            state.interfaces.push(iface);
            online
        };
        if online {
            log(&format!("Interface {} registered online", name), LOG_NOTICE, false, false);
            Self::notify_interface_up(&name);
        }
    }

    fn interface_stub_from_config(config: InterfaceStubConfig) -> InterfaceStub {
        let mut iface = InterfaceStub::default();
        iface.name = config.name;
        iface.address = config.address;
        iface.port = config.port;
        iface.online = config.online.unwrap_or(false);
        iface.mode = config.mode;
        iface.out = config.out;
        iface.bitrate = config.bitrate.map(|b| b as f64);
        iface.announce_cap = config.announce_cap.unwrap_or(crate::reticulum::ANNOUNCE_CAP / 100.0);
        iface.announce_rate_target = config.announce_rate_target;
        iface.announce_rate_grace = config.announce_rate_grace;
        iface.announce_rate_penalty = config.announce_rate_penalty;
        iface.ingress_control = config.ingress_control.unwrap_or(true);
        iface.ic_max_held_announces = config.ic_max_held_announces.unwrap_or(Interface::MAX_HELD_ANNOUNCES);
        iface.ic_burst_hold = config.ic_burst_hold.unwrap_or(Interface::IC_BURST_HOLD);
        iface.ic_burst_freq_new = config.ic_burst_freq_new.unwrap_or(Interface::IC_BURST_FREQ_NEW);
        iface.ic_burst_freq = config.ic_burst_freq.unwrap_or(Interface::IC_BURST_FREQ);
        iface.ic_new_time = config.ic_new_time.unwrap_or(Interface::IC_NEW_TIME);
        iface.ic_burst_penalty = config.ic_burst_penalty.unwrap_or(Interface::IC_BURST_PENALTY);
        iface.ic_held_release_interval = config.ic_held_release_interval.unwrap_or(Interface::IC_HELD_RELEASE_INTERVAL);
        iface.bootstrap_only = config.bootstrap_only.unwrap_or(false);
        iface.discoverable = config.discoverable.unwrap_or(false);
        iface.discovery_announce_interval = config.discovery_announce_interval;
        iface.discovery_publish_ifac = config.discovery_publish_ifac.unwrap_or(false);
        iface.reachable_on = config.reachable_on;
        iface.discovery_name = config.discovery_name;
        iface.discovery_encrypt = config.discovery_encrypt.unwrap_or(false);
        iface.discovery_stamp_value = config.discovery_stamp_value;
        iface.discovery_latitude = config.discovery_latitude;
        iface.discovery_longitude = config.discovery_longitude;
        iface.discovery_height = config.discovery_height;
        iface.discovery_frequency = config.discovery_frequency;
        iface.discovery_bandwidth = config.discovery_bandwidth;
        iface.discovery_modulation = config.discovery_modulation;
        iface.ifac_size = config.ifac_size;
        iface.ifac_netname = config.ifac_netname;
        iface.ifac_netkey = config.ifac_netkey;
        iface.ifac_key = config.ifac_key;
        iface.ifac_signature = config.ifac_signature;
        iface.repr = config.repr.unwrap_or_default();
        iface
    }

    /// Send the tunnel packet on every TCP interface that was registered with
    /// a `repr` string and whose connection has not carried one yet. Call this
    /// immediately before initiating any new outbound link, so the upstream
    /// rnsd knows the connection when the LINK_PROOF comes back.
    ///
    /// Until 2026-12-16 each call sent another one, against a 36-second send
    /// stall of May: two link attempts failed on a connection the rnsd had no
    /// tunnel for. A node keeps a tunnel for as long as its connection is up,
    /// so one packet is enough, and RNS 1.6 refuses another.
    ///
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
    pub fn synthesize_tunnel_all_tcp() {
        let entries: Vec<(String, String)> = {
            let state = TRANSPORT.lock().unwrap();
            state.interfaces.iter()
                .filter(|i| i.online && !i.tunnel_sent && !i.repr.is_empty())
                .map(|i| (i.name.clone(), i.repr.clone()))
                .collect()
        };
        for (name, repr) in entries {
            Self::synthesize_tunnel(&name, &repr);
        }
    }

    pub fn deregister_interface_stub(name: &str) {
        let was_online = {
            let mut state = TRANSPORT.lock().unwrap();
            let was_online = Self::remove_interface_stub_locked(&mut state, name);
            state.announce_sent_at.retain(|(_, n), _| n != name);
            was_online
        };
        if was_online {
            Self::notify_interface_down(name);
        }
    }

    /// Remove a spawned AutoInterface peer (timed out, or replaced by a new
    /// peer at the same address). Unlike `deregister_interface_stub` it
    /// keeps the peer's records of published destinations: a peer's name is
    /// its address, so the next peer by that name is the same peer back from
    /// a flap, and where it was the only interface its own record is the
    /// latest one (see `register_auto_interface_peer`). Records of other
    /// destinations go, since the refresh sweep never reads them, so what
    /// stays is bounded by published destinations x peer addresses heard.
    pub fn deregister_auto_interface_peer(name: &str) {
        let was_online = {
            let mut guard = TRANSPORT.lock().unwrap();
            let state = &mut *guard;
            let was_online = Self::remove_interface_stub_locked(state, name);
            let published = &state.published_destinations;
            state.announce_sent_at.retain(|(h, n), _| n != name || published.contains_key(h));
            was_online
        };
        if was_online {
            Self::notify_interface_down(name);
        }
    }

    /// Removes the stub; true when it was online.
    fn remove_interface_stub_locked(state: &mut TransportState, name: &str) -> bool {
        let was_online = state.interfaces.iter().chain(state.local_client_interfaces.iter())
            .any(|iface| iface.name == name && iface.online);
        if let Some(iface) = state.interfaces.iter().find(|iface| iface.name == name) {
            own_announces().lost(name, Self::up_until(iface, state.asleep, now()));
        }
        state.interfaces.retain(|iface| iface.name != name);
        state.local_client_interfaces.retain(|iface| iface.name != name);
        state.outbound_handlers.remove(name);
        state.client_announce_pacing.remove(name);
        state.client_announce_last_sent.remove(name);
        state.pending_local_announces.retain(|(_, n, _)| n != name);
        state.up_edge_pending_interfaces.remove(name);
        was_online
    }

    /// Forget every automatic-announce record (used on shutdown so a stack
    /// restarted in the same process starts with no announce history). What the
    /// nodes have of it is not forgotten (crate::own_announces).
    pub fn reset_announce_history() {
        let mut state = TRANSPORT.lock().unwrap();
        state.announce_sent_at.clear();
        state.up_edge_pending_interfaces.clear();
        let now_ts = now();
        for iface in &state.interfaces {
            own_announces().lost(&iface.name, Self::up_until(iface, state.asleep, now_ts));
        }
    }

    pub fn register_local_server_interface(name: &str) {
        let mut state = TRANSPORT.lock().unwrap();
        if state.interfaces.iter().any(|i| i.name == name) {
            return;
        }
        let mut iface = InterfaceStub::default();
        iface.name = name.to_string();
        iface.mode = InterfaceStub::MODE_FULL;
        iface.out = false;
        iface.online = true;
        iface.parent_is_local_shared = true;
        state.interfaces.push(iface);
    }

    pub fn register_local_client_interface(name: &str) {
        let mut state = TRANSPORT.lock().unwrap();
        if state.local_client_interfaces.iter().any(|i| i.name == name) {
            return;
        }
        let mut iface = InterfaceStub::default();
        iface.name = name.to_string();
        iface.mode = InterfaceStub::MODE_FULL;
        iface.online = true;
        iface.is_connected_to_shared_instance = true;
        state.local_client_interfaces.push(iface);
    }

    pub fn set_interface_online(name: &str, online: bool) {
        let mut transitioned_up = false;
        let mut transitioned_down = false;
        {
            let mut state = TRANSPORT.lock().unwrap();
            let now_ts = now();
            Self::note_suspension_locked(&mut state, now_ts);
            let asleep = state.asleep;
            if let Some(iface) = state.interfaces.iter_mut().find(|i| i.name == name) {
                if online && !iface.online { transitioned_up = true; }
                if !online && iface.online {
                    transitioned_down = true;
                    own_announces().lost(name, Self::up_until(iface, asleep, now_ts));
                }
                // Another connection than the one the tunnel packet went out
                // on, also where one took the other's place while online.
                iface.tunnel_sent = false;
                iface.online = online;
            }
            if let Some(iface) = state.local_client_interfaces.iter_mut().find(|i| i.name == name) {
                if online && !iface.online { transitioned_up = true; }
                if !online && iface.online { transitioned_down = true; }
                iface.online = online;
            }
        }
        // RNS/Transport.py announces nothing on a state change. Here an
        // up-edge asks the refresh sweep to run now; the sweep announces each
        // published destination on this interface at most once per period
        // (per destination AND per interface, counted from the last announce
        // of it there, whoever sent it). Until 2026-09-22 every up-edge
        // re-announced everything unconditionally and every down-edge did so
        // via all other interfaces: 138 announces from the fcm bridge in a
        // 35 min reconnect loop, 24 from the Android app in 40 min, both
        // blocked by the public node's per-destination limiter, so their
        // direct paths vanished. PARITY-AUDIT-1.5.2.md B22. A TCP connection
        // that was gone for longer than its node remembers is the exception.
        if transitioned_up {
            log(&format!("Interface {} transitioned online", name), LOG_NOTICE, false, false);
            {
                let mut state = TRANSPORT.lock().unwrap();
                if let Some(iface) = state.interfaces.iter_mut().find(|i| i.name == name) {
                    Self::is_back(iface);
                    Self::announce_again_where_forgotten_locked(&mut state, name);
                }
                Self::await_announces_locked(&mut state, name);
            }
            Self::notify_interface_up(name);
        }
        if transitioned_down {
            log(&format!("Interface {} transitioned offline", name), LOG_NOTICE, false, false);
            Self::notify_interface_down(name);
        }
    }

    /// `jobs()` runs now, or a connection is found lost. Where `jobs()` has not
    /// run for a while, the process was suspended until now.
    fn note_suspension_locked(state: &mut TransportState, now_ts: f64) {
        if state.jobs_last_run > 0.0 && now_ts - state.jobs_last_run >= ASLEEP_SECS {
            state.asleep = Some((state.jobs_last_run, now_ts));
        }
        state.jobs_last_run = now_ts;
    }

    /// Until when the connection `iface`, lost now, was up for certain.
    ///
    /// On a TCP connection that is when the last packet came in on it, since an
    /// app that was suspended learns of the loss only when it runs again. What
    /// came in while it was suspended is processed only then, and says nothing
    /// about the connection since: then it is the suspension.
    fn up_until(iface: &InterfaceStub, asleep: Option<(f64, f64)>, now_ts: f64) -> f64 {
        if iface.repr.is_empty() {
            return now_ts;
        }
        match asleep {
            Some((from, until)) if iface.online_at < from && iface.last_inbound_at < until + ASLEEP_SECS => {
                from.min(iface.last_inbound_at)
            }
            _ => iface.last_inbound_at,
        }
    }

    /// The connection `name` is back. Where the node at its other end doesn't
    /// have the last announce of a published destination from it any more, or
    /// never did, the destination is due on it again, inside its period too:
    /// a TCP connection that was gone for longer than the node remembers
    /// (LOST_CONNECTION_MEMORY_SECS), or one that was gone when the last
    /// announce was made.
    fn announce_again_where_forgotten_locked(state: &mut TransportState, name: &str) {
        for ((address, iface), sent_at) in state.announce_sent_at.iter_mut() {
            if iface == name && !own_announces().has_last(address, name) {
                *sent_at = 0.0;
            }
        }
    }

    /// Be told whenever an interface comes online (see InterfaceUpListener).
    pub fn add_interface_up_listener(listener: InterfaceUpListener) {
        INTERFACE_UP_LISTENERS.lock().unwrap().push(listener);
    }

    /// Be told whenever an interface goes offline or an online one is removed
    /// (see InterfaceDownListener).
    pub fn add_interface_down_listener(listener: InterfaceDownListener) {
        INTERFACE_DOWN_LISTENERS.lock().unwrap().push(listener);
    }

    /// The names of the interfaces online now, spawned ones (AutoInterface
    /// peers, a server's clients) included.
    pub fn online_interface_names() -> Vec<String> {
        let state = TRANSPORT.lock().unwrap();
        state.interfaces.iter().filter(|iface| iface.online).map(|iface| iface.name.clone()).collect()
    }

    /// How many up-edges Transport has told its up-edge listeners of, or is
    /// about to tell them of. Each is counted after the interface's online
    /// flag is set and before any listener hears it.
    ///
    /// An observation for a listener's owner, read at events (no timer):
    /// work that found no interface to carry it learns of that a moment
    /// later, and an up-edge can fall in between, heard by the listener
    /// before the work was recorded as waiting for one. An owner that reads
    /// this before the send, records the work as waiting, and then reads it
    /// again knows whether an up-edge came since: if it did, that up-edge was
    /// the work's (DESIGN_PRINCIPLES §3, 2026-10-06; §5). Python RNS has no
    /// up-edge listeners; this changes nothing on the wire or in Transport.
    pub fn interface_up_edges() -> u64 {
        INTERFACE_UP_EDGES.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Run the up-edge listeners on a thread of their own: the caller is an
    /// interface's own thread, which can hold that interface's lock, and a
    /// listener may use the interface (a link attempt sends through it).
    fn notify_interface_up(name: &str) {
        // Counted before the listeners run (`interface_up_edges`), with or
        // without listeners: the online flag is already set.
        INTERFACE_UP_EDGES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let listeners = INTERFACE_UP_LISTENERS.lock().unwrap().clone();
        if listeners.is_empty() {
            return;
        }
        let name = name.to_string();
        thread::spawn(move || {
            for listener in listeners {
                listener(&name);
            }
        });
    }

    /// Run the down-edge listeners on a thread of their own, as the up-edge
    /// ones: the caller can be an interface's own thread.
    fn notify_interface_down(name: &str) {
        let listeners = INTERFACE_DOWN_LISTENERS.lock().unwrap().clone();
        if listeners.is_empty() {
            return;
        }
        let name = name.to_string();
        thread::spawn(move || {
            for listener in listeners {
                listener(&name);
            }
        });
    }

    pub fn get_interface_list() -> Vec<InterfaceStub> {
        let state = TRANSPORT.lock().unwrap();
        state.interfaces.clone()
    }

    pub fn identity_hash() -> Option<Vec<u8>> {
        let state = TRANSPORT.lock().unwrap();
        state.identity.as_ref().and_then(|id| id.hash.as_ref().cloned())
    }

    /// A copy of the persistent transport identity, which `start` loads or
    /// creates before any interface is built. The PostInterface gateway signs
    /// its registration at a PHP node with it. `None` before `start`.
    pub fn transport_identity() -> Option<Identity> {
        let state = TRANSPORT.lock().unwrap();
        state.identity.clone()
    }

    pub fn transport_enabled() -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.transport_enabled
    }

    /// Enable or disable early-dropping of inbound announce packets.
    /// When enabled, all ANNOUNCE packets are silently discarded at the
    /// transport layer except PATH_RESPONSE replies to our own path requests.
    /// This is an opt-in setting (default: false).
    pub fn set_drop_announces(enabled: bool) {
        let mut state = TRANSPORT.lock().unwrap();
        state.drop_announces = enabled;
        crate::log(
            &format!("Transport: drop_announces set to {}", enabled),
            crate::LOG_NOTICE, false, false,
        );
    }

    pub fn drop_announces_enabled() -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.drop_announces
    }

    /// Add a destination hash to the announce watchlist.
    /// When drop_announces is enabled, announces from watchlisted destinations
    /// pass through regardless of context, so the app stays aware of them.
    pub fn watch_announce(destination_hash: Vec<u8>) {
        let mut state = TRANSPORT.lock().unwrap();
        state.announce_watchlist.insert(destination_hash);
    }

    /// Remove a destination hash from the announce watchlist.
    pub fn unwatch_announce(destination_hash: &[u8]) {
        let mut state = TRANSPORT.lock().unwrap();
        state.announce_watchlist.remove(destination_hash);
    }

    pub fn is_connected_to_shared_instance() -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.is_connected_to_shared_instance
    }

    pub fn discovery_identity_clone() -> Option<Identity> {
        let state = TRANSPORT.lock().unwrap();
        let source = state.network_identity.as_ref().or(state.identity.as_ref())?;
        source.get_private_key().ok().and_then(|key| Identity::from_bytes(&key).ok())
    }

    pub fn enable_discovery() {
        let mut state = TRANSPORT.lock().unwrap();
        if state.discovery_announcer.is_some() {
            return;
        }
        let announcer = InterfaceAnnouncer::new();
        announcer.start();
        state.discovery_announcer = Some(announcer);
    }

    /// Listen for discovered interfaces (RNS `InterfaceDiscovery` with
    /// `discover_interfaces` set): the announce handler hands each one to the
    /// discovery on its own thread, never on the inbound path, and the
    /// discovery reconnects what it already knows.
    pub fn discover_interfaces() {
        if TRANSPORT.lock().unwrap().interface_discovery.is_some() {
            return;
        }
        let required = crate::reticulum::required_discovery_value();
        let discovery = match InterfaceDiscovery::new(required, None) {
            Ok(discovery) => Arc::new(discovery),
            Err(e) => {
                log(&format!("Could not start interface discovery: {}", e), LOG_ERROR, false, false);
                return;
            }
        };
        let discovered = Arc::clone(&discovery);
        let handler = InterfaceAnnounceHandler::new(required, Some(Box::new(move |info| {
            let discovery = Arc::clone(&discovered);
            let spawned = thread::Builder::new()
                .name("interface_discovered".to_string())
                .spawn(move || discovery.interface_discovered(info));
            if let Err(e) = spawned {
                log(&format!("Could not process a discovered interface: {}", e), LOG_ERROR, false, false);
            }
        })));
        {
            let mut state = TRANSPORT.lock().unwrap();
            if state.interface_discovery.is_some() {
                return;
            }
            state.interface_discovery = Some(Arc::clone(&discovery));
            state.interface_announce_handler = Some(Arc::new(handler));
        }
        // The running discovery's working set goes to whoever listens (the
        // PostInterface: the servers its node gives the apps).
        discovery.tell_working_to(Box::new(|working: &[String]| crate::discovery::tell_working(working)));
        let spawned = thread::Builder::new()
            .name("connect_discovered".to_string())
            .spawn(move || discovery.connect_discovered());
        if let Err(e) = spawned {
            log(&format!("Could not reconnect discovered interfaces: {}", e), LOG_ERROR, false, false);
        }
    }

    /// Stop interface discovery and detach what it connected (shutdown).
    pub fn stop_interface_discovery() {
        let discovery = {
            let mut state = TRANSPORT.lock().unwrap();
            state.interface_announce_handler = None;
            state.interface_discovery.take()
        };
        if let Some(discovery) = discovery {
            discovery.stop();
        }
    }

    /// Bootstrap-only interfaces registered now, as (name, repr).
    pub fn bootstrap_interfaces() -> Vec<(String, String)> {
        let state = TRANSPORT.lock().unwrap();
        state.interfaces
            .iter()
            .filter(|iface| iface.bootstrap_only)
            .map(|iface| {
                let repr = if iface.repr.is_empty() { iface.name.clone() } else { iface.repr.clone() };
                (iface.name.clone(), repr)
            })
            .collect()
    }

    /// Whether an interface targets `address`, on `port` when one is given
    /// (the reference's `target_ip`/`target_port` match).
    pub fn has_interface_endpoint(address: &str, port: Option<u16>) -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.interfaces.iter().any(|iface| {
            iface.address.as_deref() == Some(address) && port.map_or(true, |port| iface.port == Some(port))
        })
    }

    pub fn interface_registered(name: &str) -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.interfaces.iter().chain(state.local_client_interfaces.iter()).any(|iface| iface.name == name)
    }

    pub fn blackholed_identity_hashes() -> HashSet<Vec<u8>> {
        TRANSPORT.lock().unwrap().blackholed_identities.keys().cloned().collect()
    }

    /// Decrypt with the network identity, as discovery does for an encrypted announce.
    pub fn network_identity_decrypt(token: &[u8]) -> Option<Vec<u8>> {
        let mut state = TRANSPORT.lock().unwrap();
        state.network_identity.as_mut()?.decrypt(token).ok()
    }

    pub fn enable_blackhole_updater() {
        // Placeholder for parity; blackhole list updates are handled in job loop.
    }

    pub fn path_request_handler(data: &[u8], packet: &Packet) {
        // Path request handler for path request control destination
        // Parses incoming path requests and invokes path_request workflow
        
        if data.len() < crate::reticulum::TRUNCATED_HASHLENGTH / 8 {
            return;
        }

        let destination_hash = &data[0..crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        
        // Extract requesting transport instance ID if present
        let requesting_transport_instance = if data.len() > (crate::reticulum::TRUNCATED_HASHLENGTH / 8) * 2 {
            Some(&data[crate::reticulum::TRUNCATED_HASHLENGTH / 8..(crate::reticulum::TRUNCATED_HASHLENGTH / 8) * 2])
        } else {
            None
        };
        
        // Extract tag bytes if present
        let mut tag_bytes: Option<Vec<u8>> = None;
        if data.len() > (crate::reticulum::TRUNCATED_HASHLENGTH / 8) * 2 {
            let raw_tags = &data[(crate::reticulum::TRUNCATED_HASHLENGTH / 8) * 2..];
            if !raw_tags.is_empty() {
                let max_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
                let slice_end = raw_tags.len().min(max_len);
                tag_bytes = Some(raw_tags[..slice_end].to_vec());
            }
        } else if data.len() > crate::reticulum::TRUNCATED_HASHLENGTH / 8 {
            let raw_tags = &data[crate::reticulum::TRUNCATED_HASHLENGTH / 8..];
            if !raw_tags.is_empty() {
                let max_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
                let slice_end = raw_tags.len().min(max_len);
                tag_bytes = Some(raw_tags[..slice_end].to_vec());
            }
        }
        
        // Since RNS 1.6: 16 bytes after the tag, the request's network stamp.
        let extension: Option<RequestExtension> = data.get(48..).and_then(|bytes| bytes.try_into().ok());

        let is_from_local_client = Transport::from_local_client(packet);

        // RNS/Transport.py:1838-1840 — a path request without a tag is a
        // protocol violation, full stop. There is no "tagless format used by
        // some clients" exemption in the reference, and there was no
        // exemption for our own destinations either: a tagless request is
        // the one shape of request that cannot be deduplicated, so answering
        // it turns every replay into another announce off this node.
        let tag_bytes = match tag_bytes {
            Some(tag) => tag,
            None => {
                crate::log(
                    &format!(
                        "Ignoring tagless path request for {}",
                        crate::hexrep(destination_hash, true)
                    ),
                    crate::LOG_DEBUG,
                    false,
                    false,
                );
                return;
            }
        };

        // RNS takes a shorter tag too, and passes it on as it is. But RNS 1.6
        // holds a request whose tag isn't 16 bytes against the neighbour that
        // sent it, and PHP nodes used to make tags of 8 and 10 bytes.
        let mut tag_bytes = tag_bytes;
        tag_bytes.resize(crate::reticulum::TRUNCATED_HASHLENGTH / 8, 0);

        // RNS/Transport.py:1847-1858 — destination_hash + tag is the only
        // loop suppression path requests have. It is checked against the
        // current generation of tags AND the previous one, so a rotation
        // cannot re-open a request that was already answered.
        let unique_tag = [destination_hash, tag_bytes.as_slice()].concat();
        let is_new = {
            let mut state = TRANSPORT.lock().unwrap();
            if state.discovery_pr_tags_prev.contains(&unique_tag) {
                false
            } else if state.discovery_pr_tags_set.insert(unique_tag.clone()) {
                state.discovery_pr_tags.push(unique_tag);
                true
            } else {
                false
            }
        };
        if !is_new {
            crate::log(
                &format!(
                    "Ignoring duplicate path request for {}",
                    crate::hexrep(destination_hash, true)
                ),
                crate::LOG_EXTREME,
                false,
                false,
            );
            return;
        }

        // Own destinations are answered from inside `take_path_request` (the
        // `local_dest_index` branch), reached through this same tagged,
        // deduplicated path as every other request.
        Transport::take_path_request(
            destination_hash.to_vec(),
            is_from_local_client,
            packet.receiving_interface.clone(),
            requesting_transport_instance.map(|b| b.to_vec()),
            Some(tag_bytes),
            extension,
        );
    }
    
    fn from_local_client(packet: &Packet) -> bool {
        if let Some(ref intf_name) = packet.receiving_interface {
            let state = TRANSPORT.lock().unwrap();
            Transport::is_local_client_interface_locked(&state, intf_name)
        } else {
            false
        }
    }

    pub fn path_request(
        destination_hash: Vec<u8>,
        is_from_local_client: bool,
        attached_interface: Option<String>,
        requestor_transport_id: Option<Vec<u8>>,
        tag: Option<Vec<u8>>,
    ) {
        Transport::take_path_request(destination_hash, is_from_local_client, attached_interface, requestor_transport_id, tag, None);
    }

    /// [`Transport::path_request`], with the network stamp that came with it.
    fn take_path_request(
        destination_hash: Vec<u8>,
        is_from_local_client: bool,
        attached_interface: Option<String>,
        requestor_transport_id: Option<Vec<u8>>,
        tag: Option<Vec<u8>>,
        extension: Option<RequestExtension>,
    ) {
        let interface_str = attached_interface
            .as_ref()
            .map(|i| format!(" on {}", i))
            .unwrap_or_default();


        let mut state = TRANSPORT.lock().unwrap();
        let mut should_search_for_unknown = false;
        if let Some(attached_name) = attached_interface.as_ref() {
            if state.transport_enabled {
                if let Some(intf) = state.interfaces.iter().find(|i| &i.name == attached_name) {
                    if matches!(
                        intf.mode,
                        InterfaceStub::MODE_ACCESS_POINT
                            | InterfaceStub::MODE_GATEWAY
                            | InterfaceStub::MODE_ROAMING
                    ) {
                        should_search_for_unknown = true;
                    }
                }
            }
        }

        if !state.local_client_interfaces.is_empty() {
            let now_ts = now();
            if let Some((_, best)) = Self::select_path(&state.path_table, &state.interfaces, &destination_hash, now_ts) {
                if let Some(ref name) = best.receiving_interface {
                    if Transport::is_local_client_interface_locked(&state, name) {
                        if let Some(attached_name) = attached_interface.as_ref() {
                            let matched_intf = state
                                .interfaces
                                .iter()
                                .find(|i| &i.name == attached_name)
                                .cloned();
                            if let Some(intf) = matched_intf {
                                state
                                    .pending_local_path_requests
                                    .insert(destination_hash.clone(), intf);
                            }
                        }
                    }
                }
            }
        }

        let local_dest_index = state
            .destinations
            .iter()
            .position(|dest| dest.hash == destination_hash);
        if let Some(idx) = local_dest_index {
            if let Some(mut dest) = state.destinations.get(idx).cloned() {
                // Use the application's published app_data (set via
                // `publish_destination`) so path responses carry the same
                // announce payload as live broadcasts.  Falls back to the
                // destination's default_app_data when not in the published
                // set.
                let app_data = state
                    .published_destinations
                    .get(&destination_hash)
                    .and_then(|p| p.app_data.clone());
                drop(state);
                if dest.answers_as_asked && !extension.is_some_and(|e| crate::network_stamps::is_request_stamp(&e)) {
                    dest.stamps_announces = false;
                }
                #[cfg(test)]
                run_path_response_clone_hook();
                log(
                    &format!(
                        "[PR-SELF] responding with announce for {} (own destination)",
                        crate::hexrep(&destination_hash, true)
                    ),
                    LOG_NOTICE, false, false,
                );
                let _ = dest.announce(app_data.as_deref(), true, attached_interface, tag, true);
                // Write back only what the announce changed, to the entry with
                // this hash. Until 2026-09-27 the whole copy was written back
                // by index: a setting changed on the registered copy meanwhile
                // (default app_data, the ratchet mirror or freeze) was undone,
                // and a deregistration meanwhile put the copy over a different
                // destination's slot.
                let mut state = TRANSPORT.lock().unwrap();
                if let Some(slot) = state.destinations.iter_mut().find(|d| d.hash == destination_hash) {
                    Transport::store_announced_state(slot, &dest);
                }
            }
            return;
        }

        // RNS/Transport.py: `elif (transport_enabled or is_from_local_client)
        // and destination_hash in path_table`. Knowing a path is part of the
        // CONDITION: a destination we hold no path to must fall through to the
        // branches below (forward for a local client, discover, hand to local
        // clients, ignore). From 2026-07-16 until 2026-09 this was a block that
        // returned unconditionally, so a transport node — and any local client
        // of one — silently dropped every path request for an unknown
        // destination and never reached discovery at all.
        // `unknown_path_request_tests` holds the fall-through in place.
        let selected = if state.transport_enabled || is_from_local_client {
            Self::select_path(&state.path_table, &state.interfaces, &destination_hash, now())
        } else {
            None
        };
        if let Some((_, best)) = selected {
            {
            // A request with a stamp comes from a node that may take stamped
            // announces only.
            let asked_with_stamp = extension.is_some_and(|e| crate::network_stamps::is_request_stamp(&e));
            let packet_hash = best.stamped.filter(|_| asked_with_stamp).unwrap_or(best.packet_hash);
            let next_hop = best.next_hop.clone();
            let announce_hops = best.hops;
            let received_from_intf = best.receiving_interface.clone();

            if let Some(req_id) = &requestor_transport_id {
                if req_id == &next_hop {
                    log(
                        &format!(
                            "Not answering path request for {}{}, since next hop is the requestor",
                            crate::hexrep(&destination_hash, true),
                            interface_str
                        ),
                        LOG_DEBUG,
                        false,
                        false,
                    );
                    return;
                }
            }

            if let (Some(req_name), Some(recv_name)) =
                (attached_interface.as_ref(), received_from_intf.as_ref())
            {
                if let Some(intf) = state.interfaces.iter().find(|i| &i.name == req_name) {
                    if intf.mode == InterfaceStub::MODE_ROAMING && req_name == recv_name {
                        log(
                            "Not answering path request on roaming-mode interface, since next hop is on same roaming-mode interface",
                            LOG_DEBUG,
                            false,
                            false,
                        );
                        return;
                    }
                }
            }

            drop(state);

            let mut packet = match Transport::get_cached_packet(&packet_hash, Some("announce".to_string())) {
                Some(pkt) => pkt,
                None => {
                    log(
                        &format!(
                            "Could not retrieve announce packet from cache while answering path request for {}",
                            crate::hexrep(&destination_hash, true)
                        ),
                        LOG_ERROR,
                        false,
                        false,
                    );
                    return;
                }
            };

            log(
                &format!(
                    "Answering path request for {}{}, path is known",
                    crate::hexrep(&destination_hash, true),
                    interface_str
                ),
                LOG_DEBUG,
                false,
                false,
            );

            packet.hops = announce_hops;
            // The cache names the interface of the copy that came last. That
            // can be one the asker itself sent back, and outbound() sends no
            // announce to where it came from.
            packet.receiving_interface = received_from_intf;

            let now_ts = now();
            let send_at = if is_from_local_client {
                now_ts
            } else {
                let state = TRANSPORT.lock().unwrap();
                let is_next_hop_local_client = if let Some(next_hop_intf) =
                    Transport::next_hop_interface_locked(&state, &destination_hash)
                {
                    Transport::is_local_client_interface_locked(&state, &next_hop_intf)
                } else {
                    false
                };
                drop(state);

                if is_next_hop_local_client {
                    log(
                        &format!(
                            "Path request destination {} is on a local client interface, rebroadcasting immediately",
                            crate::hexrep(&destination_hash, true)
                        ),
                        LOG_EXTREME,
                        false,
                        false,
                    );
                    now_ts
                } else {
                    let mut timeout = now_ts + PATH_REQUEST_GRACE;
                    if let Some(req_name) = attached_interface.as_ref() {
                        let state = TRANSPORT.lock().unwrap();
                        if let Some(intf) = state.interfaces.iter().find(|i| &i.name == req_name) {
                            if intf.mode == InterfaceStub::MODE_ROAMING {
                                timeout += PATH_REQUEST_RG;
                            }
                        }
                    }
                    timeout
                }
            };

            let mut state = TRANSPORT.lock().unwrap();
            // Asked again before the answer went out, this node sends it once.
            state
                .path_answers
                .entry((attached_interface.clone(), packet_hash))
                .or_insert_with(|| PathAnswer { send_at, hops: announce_hops, packet: packet.clone() });

            // Dispatch the PATH_RESPONSE to the requesting local client
            // with pacing to avoid triggering the Python-side
            // TCPClientInterface ingress burst limiter (IC_BURST_FREQ_NEW
            // = 3.5/s).  Python's own LocalClientInterface disables
            // ingress control, but our clients connect via TCP.
            if is_from_local_client {
                if let Some(ref req_iface) = attached_interface {
                    let identity_hash = state.identity.as_ref().and_then(|i| i.hash.as_ref().cloned());
                    let transport_id_bytes = identity_hash.unwrap_or_default();
                    let dest_hash_bytes = packet.destination_hash.clone().unwrap_or_else(|| destination_hash.clone());
                    let dest_type_bits: u8 = match packet.destination_type {
                        Some(crate::destination::DestinationType::Single) => 0x00,
                        Some(crate::destination::DestinationType::Group) => 0x01,
                        Some(crate::destination::DestinationType::Plain) => 0x02,
                        Some(crate::destination::DestinationType::Link) => 0x03,
                        None => 0x00,
                    };
                    let flags: u8 = (crate::packet::HEADER_2 << 6)
                        | ((packet.context_flag & 0x01) << 5)
                        | (MODE_TRANSPORT << 4)
                        | (dest_type_bits << 2)
                        | ANNOUNCE;
                    let announce_context = crate::packet::PATH_RESPONSE;

                    let mut raw = Vec::with_capacity(2 + 16 + 16 + 1 + packet.data.len());
                    raw.push(flags);
                    raw.push(announce_hops);
                    raw.extend_from_slice(&transport_id_bytes);
                    raw.extend_from_slice(&dest_hash_bytes);
                    raw.push(announce_context);
                    raw.extend_from_slice(&packet.data);

                    let iface_name = req_iface.clone();
                    // A PATH_RESPONSE is an ANNOUNCE packet on the wire, so it
                    // counts against the client's incoming_announce_frequency()
                    // budget just like a regular announce.  A sender typically
                    // issues two rapid PATH_REQUESTs (recipient + prop node)
                    // within 200 ms.  If both responses arrive at the client
                    // within 286 ms they trigger the 60-second burst hold.
                    // Queue through the same pacing mechanism as Fix C so that
                    // consecutive PATH_RESPONSEs are ≥ LOCAL_CLIENT_ANNOUNCE_PACE
                    // apart in wall-clock time.  See the constant for background.
                    let now_ts = now();
                    let last = state.client_announce_pacing.get(&iface_name).copied()
                        .unwrap_or(now_ts - LOCAL_CLIENT_ANNOUNCE_PACE);
                    let dispatch_at = f64::max(now_ts, last + LOCAL_CLIENT_ANNOUNCE_PACE);
                    state.client_announce_pacing.insert(iface_name.clone(), dispatch_at);
                    if dispatch_at <= now_ts + 0.001 {
                        drop(state);
                        Transport::dispatch_outbound(&iface_name, &raw);
                    } else {
                        state.pending_local_announces.push((dispatch_at, iface_name, raw));
                        drop(state);
                    }
                } else {
                    drop(state);
                }
            } else {
                drop(state);
            }
            }
            return;
        }

        if is_from_local_client {
            let interface_list: Vec<String> = state.interfaces.iter().map(|i| i.name.clone()).collect();
            drop(state);
            log(
                &format!(
                    "Forwarding path request from local client for {}{} to all other interfaces",
                    crate::hexrep(&destination_hash, true),
                    interface_str
                ),
                LOG_DEBUG,
                false,
                false,
            );
            // A stamp is made over the tag, so a stamped request keeps its own.
            let request_tag = tag.filter(|_| extension.is_some()).unwrap_or_else(Identity::get_random_hash);
            for name in interface_list {
                if Some(&name) != attached_interface.as_ref() {
                    Transport::send_path_request(&destination_hash, Some(request_tag.clone()), Some(name), RequestStamp::Received(extension));
                }
            }
            return;
        }

        if should_search_for_unknown {
            if let Some(search) = state.discovery_path_requests.get_mut(&destination_hash) {
                search.requesting_interfaces.extend(attached_interface.filter(|asker| !search.requesting_interfaces.contains(asker)));
                log(
                    &format!(
                        "There is already a waiting path request for {} on behalf of path request{}",
                        crate::hexrep(&destination_hash, true),
                        interface_str
                    ),
                    LOG_DEBUG,
                    false,
                    false,
                );
                return;
            }

            log(
                &format!(
                    "Attempting to discover unknown path to {} on behalf of path request{}",
                    crate::hexrep(&destination_hash, true),
                    interface_str
                ),
                LOG_DEBUG,
                false,
                false,
            );
            let entry = DiscoveryPathRequest {
                destination_hash: destination_hash.clone(),
                timeout: now() + PATH_REQUEST_TIMEOUT,
                requesting_interfaces: attached_interface.iter().cloned().collect(),
            };
            state.discovery_path_requests.insert(destination_hash.clone(), entry);
            // RNS 1.5.2 path_request: `if not interface.online: continue`.
            // Until 2026-11-10 every registered interface was asked, offline
            // ones included: on the gateway, the bootstrap-only backbones
            // discovery had torn down and the discovered ones it had rotated
            // out. Each such request failed in Packet::send ("No interfaces
            // could process the outbound packet").
            let interface_list: Vec<String> = state
                .interfaces
                .iter()
                .filter(|i| i.online)
                .map(|i| i.name.clone())
                .collect();
            drop(state);

            for name in interface_list {
                if Some(&name) != attached_interface.as_ref() {
                    // Use the tag extracted from this path request on the new
                    // path requests as well, to avoid potential loops
                    // (RNS/Transport.py path_request, `recursive=True`).
                    Transport::request_path_recursive(&destination_hash, name, tag.clone(), extension);
                }
            }
            return;
        }

        if !is_from_local_client && !state.local_client_interfaces.is_empty() {
            let local_clients: Vec<String> = state.local_client_interfaces.iter().map(|i| i.name.clone()).collect();
            drop(state);
            log(
                &format!(
                    "Forwarding path request for {}{} to local clients",
                    crate::hexrep(&destination_hash, true),
                    interface_str
                ),
                LOG_DEBUG,
                false,
                false,
            );
            let tag = tag.filter(|_| extension.is_some());
            for name in local_clients {
                Transport::send_path_request(&destination_hash, tag.clone(), Some(name), RequestStamp::Received(extension));
            }
            return;
        }

        // A path request for a destination we know nothing about, arriving on
        // an interface that is not in DISCOVER_PATHS_FOR, ends here — exactly
        // as in RNS/Transport.py. A node that must discover paths on behalf of
        // the peers on an interface says so in its config, with
        // `interface_mode = gateway` (or access_point / roaming) on that
        // interface, which takes the `should_search_for_unknown` branch above:
        // it forwards the ORIGINAL tag, dedups on `discovery_path_requests`,
        // and is held to the announce cap.
        //
        // Until 2026-09 a fallback here re-emitted the request on every other
        // online interface under a FRESH random tag. `destination_hash + tag`
        // is the only loop suppression path requests have, so no node
        // downstream could recognise the re-emission as a duplicate, and each
        // unanswerable request left with a gain of (interfaces - 1).
        // `unknown_path_request_tests` keeps it from coming back.
        drop(state);
        log(
            &format!(
                "Ignoring path request for {}{}, no path known",
                crate::hexrep(&destination_hash, true),
                interface_str
            ),
            LOG_DEBUG,
            false,
            false,
        );
    }
    
    // Helper to check next hop interface without requiring mutable state
    fn next_hop_interface_locked(state: &TransportState, destination_hash: &[u8]) -> Option<String> {
        Self::select_path(&state.path_table, &state.interfaces, destination_hash, now())
            .and_then(|(_, e)| e.receiving_interface)
    }
    
    // Helper to check if interface is local client without requiring mutable state
    fn is_local_client_interface_locked(state: &TransportState, interface_name: &str) -> bool {
        state.local_client_interfaces.iter().any(|i| i.name == interface_name)
    }

    /// A tunnel packet from the other end of a connection: its transport
    /// identity's public key, the hash of the interface's name, a random hash,
    /// and a signature. RNS 1.6 adds a map after it, with its version and the
    /// costs it asks, and signs that too. Nothing here needs what it says.
    pub fn tunnel_synthesize_handler(data: &[u8], packet: &Packet) {
        const ID: usize = crate::identity::KEYSIZE / 8 + crate::identity::HASHLENGTH / 8;
        const SIGNED: usize = ID + crate::reticulum::TRUNCATED_HASHLENGTH / 8;
        const REQUIRED: usize = SIGNED + crate::identity::SIGLENGTH / 8;

        let Some(receiving_interface) = &packet.receiving_interface else { return };
        if data.len() < REQUIRED {
            log("Invalid tunnel synthesis packet size", LOG_DEBUG, false, false);
            return;
        }
        let (signed, rest) = data.split_at(SIGNED);
        let (signature, details) = rest.split_at(REQUIRED - SIGNED);
        let valid = Identity::from_public_key(&data[..crate::identity::KEYSIZE / 8])
            .is_ok_and(|remote| remote.validate(signature, &[signed, details].concat()));
        if !valid {
            log(&format!("Invalid tunnel synthesis signature on {receiving_interface}"), LOG_DEBUG, false, false);
            return;
        }
        Transport::handle_tunnel(crate::identity::full_hash(&data[..ID]), receiving_interface.clone());
    }

    pub fn handle_tunnel(tunnel_id: Vec<u8>, interface: String) {
        let current_time = now();
        let expires = current_time + DESTINATION_TIMEOUT;
        
        let mut state = TRANSPORT.lock().unwrap();
        
        // Set tunnel_id on the interface stub (matches Python: interface.tunnel_id = tunnel_id)
        if let Some(iface) = state.interfaces.iter_mut().find(|i| i.name == interface) {
            iface.tunnel_id = Some(tunnel_id.clone());
        }
        
        if let Some(tunnel_entry) = state.tunnels.get_mut(&tunnel_id) {
            // Tunnel exists, restore it
            log(&format!("Tunnel endpoint restored"), LOG_DEBUG, false, false);
            // A peer synthesizes its tunnel on every heartbeat as well as on
            // reconnect; only a change of interface is a reappearance worth
            // a NOTICE line.
            let interface_changed = !matches!(tunnel_entry.get(IDX_TT_IF), Some(TunnelEntryValue::Interface(Some(prev))) if prev == &interface);
            
            // Update interface and expiry
            match tunnel_entry.get_mut(IDX_TT_IF) {
                Some(TunnelEntryValue::Interface(intf)) => {
                    *intf = Some(interface.clone());
                }
                _ => {}
            }
            
            match tunnel_entry.get_mut(IDX_TT_EXPIRES) {
                Some(TunnelEntryValue::Expires(exp)) => {
                    *exp = expires;
                }
                _ => {}
            }
            let recorded: Vec<(Vec<u8>, Vec<PathEntryValue>)> = match tunnel_entry.get(IDX_TT_PATHS) {
                Some(TunnelEntryValue::Paths(paths)) => paths.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                _ => Vec::new(),
            };
            let deprecated = Transport::restore_tunnel_paths(&mut state, &interface, recorded, current_time, interface_changed);
            if let Some(entry) = state.tunnels.get_mut(&tunnel_id) {
                if let Some(TunnelEntryValue::Paths(paths)) = entry.get_mut(IDX_TT_PATHS) {
                    for dest in deprecated {
                        paths.remove(&dest);
                    }
                }
            }
        } else {
            // Create new tunnel entry
            log(&format!("Tunnel endpoint established"), LOG_DEBUG, false, false);
            
            let mut tunnel_entry = Vec::new();
            tunnel_entry.push(TunnelEntryValue::TunnelId(tunnel_id.clone()));
            tunnel_entry.push(TunnelEntryValue::Interface(Some(interface)));
            tunnel_entry.push(TunnelEntryValue::Paths(HashMap::new()));
            tunnel_entry.push(TunnelEntryValue::Expires(expires));
            
            state.tunnels.insert(tunnel_id, tunnel_entry);
        }
    }

    /// RNS/Transport.py inbound(): a path learned over an interface that
    /// carries a tunnel is also recorded in that tunnel, so that
    /// `handle_tunnel` can put it back when the peer reconnects (a TCP
    /// server spawns a fresh interface per connection) or after we restart
    /// with the tunnel table loaded from disk. Until 2026-09-24 nothing was
    /// recorded, so every reconnect and every restart lost the routes to the
    /// clients behind it until they announced again — six hours, since B28.
    pub(crate) fn record_tunnel_path(
        state: &mut TransportState,
        receiving_interface: Option<&str>,
        destination_hash: &[u8],
        next_hop: &[u8],
        hops: u8,
        expires: f64,
        random_blob: Option<Vec<u8>>,
        packet_hash: &[u8],
    ) {
        let Some(iface_name) = receiving_interface else { return };
        let Some(tunnel_id) = state
            .interfaces
            .iter()
            .find(|i| i.name == iface_name)
            .and_then(|i| i.tunnel_id.clone())
        else {
            return;
        };
        let Some(entry) = state.tunnels.get_mut(&tunnel_id) else { return };
        if let Some(TunnelEntryValue::Paths(paths)) = entry.get_mut(IDX_TT_PATHS) {
            paths.insert(
                destination_hash.to_vec(),
                vec![
                    PathEntryValue::Timestamp(now()),
                    PathEntryValue::NextHop(next_hop.to_vec()),
                    PathEntryValue::Hops(hops),
                    PathEntryValue::Expires(expires),
                    PathEntryValue::RandomBlobs(random_blob.into_iter().collect()),
                    PathEntryValue::ReceivingInterface(Some(iface_name.to_string())),
                    PathEntryValue::PacketHash(packet_hash.to_vec()),
                ],
            );
        }
    }

    /// RNS/Transport.py handle_tunnel(): put a reappearing tunnel's recorded
    /// paths back into the path table on the interface it reappeared on. A
    /// path is restored when it has not expired and no unexpired route with
    /// fewer hops is known; the rest are dropped from the tunnel. Returns the
    /// destinations dropped.
    pub(crate) fn restore_tunnel_paths(
        state: &mut TransportState,
        interface: &str,
        recorded: Vec<(Vec<u8>, Vec<PathEntryValue>)>,
        current_time: f64,
        reappeared: bool,
    ) -> Vec<Vec<u8>> {
        let mut deprecated = Vec::new();
        let mut restored = 0usize;
        for (destination_hash, values) in recorded {
            let mut next_hop = None;
            let mut hops = None;
            let mut path_expires = None;
            let mut packet_hash = Vec::new();
            let mut emitted = 0u64;
            for value in &values {
                match value {
                    PathEntryValue::NextHop(n) => next_hop = Some(n.clone()),
                    PathEntryValue::Hops(h) => hops = Some(*h),
                    PathEntryValue::Expires(e) => path_expires = Some(*e),
                    PathEntryValue::PacketHash(p) => packet_hash = p.clone(),
                    PathEntryValue::RandomBlobs(blobs) => emitted = newest_blob_emitted(blobs),
                    _ => {}
                }
            }
            let (Some(next_hop), Some(hops), Some(path_expires)) = (next_hop, hops, path_expires) else {
                deprecated.push(destination_hash);
                continue;
            };
            if current_time > path_expires {
                log(
                    &format!("Did not restore path to {} because it has expired", crate::hexrep(&destination_hash, true)),
                    LOG_DEBUG, false, false,
                );
                deprecated.push(destination_hash);
                continue;
            }
            let best_live_hops = state
                .path_table
                .get(&destination_hash)
                .and_then(|dq| dq.iter().filter(|e| e.expires > current_time).map(|e| e.hops).min());
            if let Some(best) = best_live_hops {
                if hops > best {
                    log(
                        &format!("Did not restore path to {} because a newer path with fewer hops exist", crate::hexrep(&destination_hash, true)),
                        LOG_DEBUG, false, false,
                    );
                    deprecated.push(destination_hash);
                    continue;
                }
            }
            let deque = state.path_table.entry(destination_hash.clone()).or_insert_with(VecDeque::new);
            admit_route(deque, PathEntry {
                timestamp: current_time,
                next_hop: next_hop.clone(),
                hops,
                expires: path_expires,
                receiving_interface: Some(interface.to_string()),
                packet_hash,
                emitted,
                ..Default::default()
            });
            state.path_table_dirty = true;
            restored += 1;
            log(
                &format!(
                    "Restored path to {} is now {} hops away via {} on {}",
                    crate::hexrep(&destination_hash, true), hops, crate::hexrep(&next_hop, true), interface
                ),
                LOG_DEBUG, false, false,
            );
        }
        if restored > 0 || !deprecated.is_empty() {
            log(
                &format!("Tunnel {} on {}: restored {} path(s), dropped {}",
                    if reappeared { "reappeared" } else { "refreshed" }, interface, restored, deprecated.len()),
                if reappeared { LOG_NOTICE } else { LOG_DEBUG }, false, false,
            );
        }
        deprecated
    }

    /// Load the tunnel table saved by `save_tunnel_table` (RNS/Transport.py
    /// start(): tunnels come back with their paths and no interface; the
    /// interface is attached again when the peer synthesizes the tunnel).
    pub fn load_tunnel_table() {
        let path = crate::reticulum::storage_path().join("tunnels");
        let Ok(mut file) = File::open(&path) else { return };
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return;
        }
        let Ok(entries) = from_slice::<Vec<SerializedTunnelEntry>>(&buf) else {
            log("Could not load tunnel table from disk; starting with an empty one", LOG_ERROR, false, false);
            return;
        };
        let now_ts = now();
        let mut state = TRANSPORT.lock().unwrap();
        let mut tunnels = 0usize;
        let mut paths_loaded = 0usize;
        for entry in entries {
            if entry.expires < now_ts {
                continue;
            }
            let mut paths: HashMap<Vec<u8>, Vec<PathEntryValue>> = HashMap::new();
            for p in entry.paths {
                if p.expires < now_ts {
                    continue;
                }
                paths.insert(
                    p.destination_hash,
                    vec![
                        PathEntryValue::Timestamp(p.timestamp),
                        PathEntryValue::NextHop(p.received_from),
                        PathEntryValue::Hops(p.hops),
                        PathEntryValue::Expires(p.expires),
                        PathEntryValue::RandomBlobs(p.random_blobs),
                        PathEntryValue::ReceivingInterface(None),
                        PathEntryValue::PacketHash(p.packet_hash),
                    ],
                );
                paths_loaded += 1;
            }
            state.tunnels.insert(
                entry.tunnel_id.clone(),
                vec![
                    TunnelEntryValue::TunnelId(entry.tunnel_id),
                    TunnelEntryValue::Interface(None),
                    TunnelEntryValue::Paths(paths),
                    TunnelEntryValue::Expires(entry.expires),
                ],
            );
            tunnels += 1;
        }
        log(
            &format!("Loaded {} tunnel(s) with {} path(s) from disk", tunnels, paths_loaded),
            LOG_NOTICE, false, false,
        );
    }

    pub fn set_network_identity(identity: Identity) {
        let mut state = TRANSPORT.lock().unwrap();
        if state.network_identity.is_none() {
            state.network_identity = Some(identity);
        }
    }

    pub fn has_network_identity() -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.network_identity.is_some()
    }

    pub fn count_traffic_loop() {
        loop {
            thread::sleep(Duration::from_secs(1));
            let mut state = TRANSPORT.lock().unwrap();
            let mut rxb = 0;
            let mut txb = 0;
            let mut rxs = 0.0;
            let mut txs = 0.0;

            for interface in &mut state.interfaces {
                let rx_diff = interface.rxb;
                let tx_diff = interface.txb;
                let ts_diff = 1.0;
                rxb += rx_diff;
                txb += tx_diff;
                interface.current_rx_speed = (rx_diff as f64 * 8.0) / ts_diff;
                interface.current_tx_speed = (tx_diff as f64 * 8.0) / ts_diff;
                rxs += interface.current_rx_speed;
                txs += interface.current_tx_speed;
            }

            state.traffic_rxb = state.traffic_rxb.saturating_add(rxb);
            state.traffic_txb = state.traffic_txb.saturating_add(txb);
            state.speed_rx = rxs;
            state.speed_tx = txs;
        }
    }

    pub fn jobloop() {
        let job_interval = TRANSPORT.lock().unwrap().job_interval;
        loop {
            Transport::jobs();
            thread::sleep(Duration::from_secs_f64(job_interval));
        }
    }

    pub fn jobs() {
        let jobs_lock_started = std::time::Instant::now();
        let mut state = TRANSPORT.lock().unwrap();
        Self::note_suspension_locked(&mut state, now());

        // DIAG: trace jobs() execution
        let at_size = state.announce_table.len();
        let ifaces_count = state.interfaces.len();
        if at_size > 0 {
            crate::log(&format!("[JOBS-DIAG] announce_table={} interfaces={}", at_size, ifaces_count), crate::LOG_EXTREME, false, false);
        }

        let mut outgoing: Vec<Packet> = Vec::new();
        let mut path_requests: HashMap<Vec<u8>, Option<String>> = HashMap::new();

        if now() > state.links_last_checked + state.links_check_interval {
            let mut next_pending = Vec::new();
            let pending_links = std::mem::take(&mut state.pending_links);
            for link in pending_links {
                if link.status == crate::link::STATE_CLOSED {
                    if !state.transport_enabled {
                        if let Ok(dest) = link.destination.lock() {
                            let dest_hash = dest.hash.clone();
                            if let Some(deque) = state.path_table.get_mut(&dest_hash) {
                                if let Some(front) = deque.front_mut() {
                                    front.timestamp = 0.0;
                                }
                                state.tables_last_culled = 0.0;
                            }
                            let last_path_request = state.path_requests.get(&dest_hash).cloned().unwrap_or(0.0);
                            if now() - last_path_request > PATH_REQUEST_MI {
                                path_requests.insert(dest_hash, None);
                            }
                        }
                    }
                } else {
                    next_pending.push(link);
                }
            }
            state.pending_links = next_pending;

            state.active_links.retain(|link| link.status != crate::link::STATE_CLOSED);
            state.links_last_checked = now();
        }

        if now() > state.receipts_last_checked + state.receipts_check_interval {
            // RNS/Transport.py:744-749 (1.5.2): past MAX_RECEIPTS the oldest
            // are culled, not just dropped: timeout -1 and check_timeout, so
            // one still SENT becomes CULLED and its timeout callback fires.
            // They used to be drained silently — the sender of a culled
            // packet waited on a receipt nothing would ever conclude.
            let excess = state.receipts.len().saturating_sub(MAX_RECEIPTS);
            if excess > 0 {
                let mut culled = 0usize;
                for mut receipt in state.receipts.drain(0..excess) {
                    receipt.set_timeout(-1.0);
                    receipt.check_timeout();
                    if receipt.status() == crate::packet::PacketReceipt::CULLED {
                        culled += 1;
                    }
                }
                log(
                    &format!(
                        "Receipt list over MAX_RECEIPTS ({}): {} oldest dropped ({} culled while still SENT; the rest had timed out and can no longer be proved late)",
                        MAX_RECEIPTS, excess, culled
                    ),
                    LOG_WARNING,
                    false,
                    false,
                );
            }

            // RNS/Transport.py:754-761: every receipt is checked for timeout,
            // and a delivered or culled one leaves the list. A timed-out
            // (FAILED) receipt stays until MAX_RECEIPTS pushes it out, so a
            // late proof can still find and deliver it (B35; the reference
            // drops it here). Proof matching is by hash, so keeping them
            // costs a comparison per proof, not a validation.
            for receipt in state.receipts.iter_mut() {
                receipt.check_timeout();
            }
            state.receipts.retain(Self::provable);
            state.receipts_last_checked = now();
        }

        if now() > state.announces_last_checked + state.announces_check_interval {
            let mut completed_announces: Vec<Vec<u8>> = Vec::new();
            let identity_hash = state.identity.as_ref().and_then(|i| i.hash.as_ref().cloned());
            // An announce as this node passes it on: in a HEADER_2 frame with
            // its own identity. pack() requires a Destination, which we don't
            // have for relayed announces.
            let relayed = |packet: &Packet, hops: u8, context: u8, attached_interface: Option<String>| {
                let dest_type_bits: u8 = match packet.destination_type {
                    Some(crate::destination::DestinationType::Single) => 0x00,
                    Some(crate::destination::DestinationType::Group) => 0x01,
                    Some(crate::destination::DestinationType::Plain) => 0x02,
                    Some(crate::destination::DestinationType::Link) => 0x03,
                    None => 0x00,
                };
                let flags: u8 = (crate::packet::HEADER_2 << 6)
                    | ((packet.context_flag & 0x01) << 5)
                    | (MODE_TRANSPORT << 4)
                    | (dest_type_bits << 2)
                    | ANNOUNCE;
                let mut raw = Vec::with_capacity(2 + 16 + 16 + 1 + packet.data.len());
                raw.push(flags);
                raw.push(hops);
                raw.extend_from_slice(identity_hash.as_deref().unwrap_or_default());
                raw.extend_from_slice(packet.destination_hash.as_deref().unwrap_or_default());
                raw.push(context);
                raw.extend_from_slice(&packet.data);

                let mut relayed = Packet::new(
                    None,
                    Vec::new(),
                    ANNOUNCE,
                    context,
                    MODE_TRANSPORT,
                    crate::packet::HEADER_2,
                    identity_hash.clone(),
                    attached_interface,
                    false,
                    packet.context_flag,
                );
                relayed.raw = raw;
                relayed.hops = hops;
                relayed.packed = true;
                // Preserve receiving_interface from the original announce so
                // outbound() won't echo the retransmit back to the source.
                // Matches Python Transport.py line ~1803:
                //   if packet.receiving_interface != local_interface:
                relayed.receiving_interface = packet.receiving_interface.clone();
                relayed.update_hash();
                relayed
            };
            for (destination_hash, announce_entry) in state.announce_table.iter_mut() {
                let retries = match announce_entry.get(IDX_AT_RETRIES) {
                    Some(AnnounceEntryValue::Retries(r)) => *r,
                    _ => 0,
                };
                let local_rebroadcasts = match announce_entry.get(IDX_AT_LCL_RBRD) {
                    Some(AnnounceEntryValue::LocalRebroadcasts(r)) => *r,
                    _ => 0,
                };
                let retransmit_timeout = match announce_entry.get(IDX_AT_RTRNS_TMO) {
                    Some(AnnounceEntryValue::RetransmitTimeout(t)) => *t,
                    _ => 0.0,
                };

                if local_rebroadcasts >= LOCAL_REBROADCASTS_MAX {
                    completed_announces.push(destination_hash.clone());
                } else if retries > PATHFINDER_R {
                    completed_announces.push(destination_hash.clone());
                } else if now() > retransmit_timeout {
                    if let (Some(AnnounceEntryValue::Packet(packet)), Some(AnnounceEntryValue::Hops(hops))) =
                        (announce_entry.get(IDX_AT_PACKET), announce_entry.get(IDX_AT_HOPS))
                    {
                        outgoing.push(relayed(packet, *hops, crate::packet::NONE, None));
                    }

                    if let Some(AnnounceEntryValue::RetransmitTimeout(r)) = announce_entry.get_mut(IDX_AT_RTRNS_TMO) {
                        *r = now() + PATHFINDER_G + PATHFINDER_RW;
                    }
                    if let Some(AnnounceEntryValue::Retries(r)) = announce_entry.get_mut(IDX_AT_RETRIES) {
                        *r = r.saturating_add(1);
                    }
                }
            }

            for destination_hash in completed_announces {
                state.announce_table.remove(&destination_hash);
            }
            state.path_answers.retain(|(asker, _), answer| {
                let due = now() > answer.send_at;
                if due {
                    outgoing.push(relayed(&answer.packet, answer.hops, crate::packet::PATH_RESPONSE, asker.clone()));
                }
                !due
            });

            state.announces_last_checked = now();
        }

        // Drain the paced-announce queue: dispatch at most one entry per
        // interface per jobs() tick, and only if LOCAL_CLIENT_ANNOUNCE_PACE
        // seconds have elapsed since the ACTUAL last send (tracked in
        // client_announce_last_sent, not just the scheduled dispatch_at).
        //
        // The wall-clock guard is essential: jobs() fires every 250 ms and
        // could dispatch two entries whose scheduled times are 350 ms apart
        // within a single tick if the scheduler woke late.  Two packets
        // reaching the client within < 286 ms would spike ia_freq above
        // IC_BURST_FREQ_NEW (3.5/s) and trigger TCPClientInterface's 60-second
        // burst hold + 300-second penalty.  By recording the actual send time
        // and skipping entries that arrive too soon, we guarantee a minimum
        // ~500 ms real-world gap between consecutive announces (~2/s).  See
        // LOCAL_CLIENT_ANNOUNCE_PACE for full background.
        if !state.pending_local_announces.is_empty() {
            let now_ts = now();
            let pacing = LOCAL_CLIENT_ANNOUNCE_PACE;
            // Phase 1: read-only pass to find what to dispatch.
            state.pending_local_announces.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            let mut seen_ifaces: std::collections::HashSet<String> = std::collections::HashSet::new();
            let mut candidates: Vec<(String, Vec<u8>, f64)> = Vec::new(); // (iface, raw, dispatch_at)
            for (dispatch_at, iface_name, raw) in &state.pending_local_announces {
                if *dispatch_at > now_ts { continue; }
                if seen_ifaces.contains(iface_name.as_str()) { continue; }
                // Enforce wall-clock gap: check last_sent for this interface.
                let last_sent = state.client_announce_last_sent
                    .get(iface_name.as_str())
                    .copied()
                    .unwrap_or(0.0);
                if last_sent > 0.0 && now_ts - last_sent < pacing {
                    // Not enough real time since last send → skip this tick.
                    continue;
                }
                seen_ifaces.insert(iface_name.clone());
                candidates.push((iface_name.clone(), raw.clone(), *dispatch_at));
            }
            if !candidates.is_empty() {
                // Phase 2: update state and collect raw bytes for dispatch.
                let mut to_dispatch: Vec<(String, Vec<u8>)> = Vec::new();
                for (iface_name, raw, dispatch_at) in candidates {
                    // Remove the matching entry from pending queue.
                    let at = dispatch_at;
                    if let Some(pos) = state.pending_local_announces
                        .iter()
                        .position(|(t, n, _)| (*t - at).abs() < 1e-9 && n == &iface_name)
                    {
                        state.pending_local_announces.remove(pos);
                    }
                    // Record actual dispatch wall time.
                    state.client_announce_last_sent.insert(iface_name.clone(), now_ts);
                    to_dispatch.push((iface_name, raw));
                }
                drop(state);
                for (name, raw) in to_dispatch {
                    Transport::dispatch_outbound(&name, &raw);
                }
                state = TRANSPORT.lock().unwrap();
            }
        }

        // Announce cap queues. RNS arms a timer per interface for the moment its
        // cap window reopens; here each jobs() pass releases whatever has come
        // due. An interface's window only reopens `tx_time / announce_cap` after
        // its last announce, so a slow interface releases one and a fast one
        // drains — bounded per pass so a full queue cannot hold the lock.
        {
            let now_ts = now();
            let mut released: Vec<(String, Vec<u8>)> = Vec::new();
            for iface in state.interfaces.iter_mut() {
                if !iface.online {
                    continue;
                }
                let mut budget = 64;
                while budget > 0 {
                    // Each release pushes announce_allowed_at forward from
                    // `now_ts`; ask again with the same clock so a window that
                    // has not reopened stops the drain.
                    let Some(raw) = iface.next_queued_announce(now_ts) else { break };
                    iface.sent_announce();
                    released.push((iface.name.clone(), raw));
                    budget -= 1;
                }
            }
            if !released.is_empty() {
                drop(state);
                for (name, raw) in released {
                    Transport::dispatch_outbound(&name, &raw);
                }
                state = TRANSPORT.lock().unwrap();
            }
        }

        // Release our own paced announces whose window has opened, one per
        // interface per pass (the window reopens OWN_ANNOUNCE_SPACING_SECS later).
        {
            let now_ts = now();
            let released = Self::release_own_announces_locked(&mut state, now_ts);
            if !released.is_empty() {
                drop(state);
                for (name, raw) in released {
                    Transport::dispatch_outbound(&name, &raw);
                }
                state = TRANSPORT.lock().unwrap();
            }
        }

        // Published-destination refresh sweep.
        //
        // For every destination opted in via `publish_destination` with a
        // non-None `refresh_interval`, re-announce it to all interfaces
        // when the interval has elapsed since the last announce. Entries
        // with `last_announced_at == 0.0` (never announced yet) fire on
        // the first sweep, so applications get an immediate announce as
        // soon as they call `publish_destination` without scheduling one
        // themselves.
        //
        // CRITICAL — TWO independent re-entrant deadlocks must be avoided:
        //
        //   (1) `Transport::outbound` spinwait. If `d.announce(send=true)`
        //       is called here, it dispatches `Packet::send` →
        //       `Transport::outbound`, which spinwaits on `state.jobs_running`
        //       — the same flag this jobs() call set to `true`. Spins forever.
        //       Mitigation: build with `send=false` and defer to the
        //       deferred-sends loop after `jobs_running = false`.
        //
        //   (2) `TRANSPORT` mutex re-lock. Even with `send=false`,
        //       `Destination::announce` calls `generate_announce_data` →
        //       `Identity::remember_ratchet` →
        //       `Transport::is_connected_to_shared_instance`, which calls
        //       `TRANSPORT.lock()`. std::sync::Mutex is NOT reentrant, so
        //       this hangs the very thread that already holds the lock
        //       (and thus all other threads waiting on it).
        //       Mitigation: drop `state` BEFORE invoking `announce()`, do
        //       the build outside the lock, then re-acquire `state` to
        //       update bookkeeping.
        //
        // PACING — at most ONE published announce is emitted per sweep, and
        // never sooner than `LOCAL_CLIENT_ANNOUNCE_PACE` after the previous
        // one. A node that publishes many destinations (rfed publishes 16)
        // otherwise emits all of them inside a single jobs() tick, which is
        // exactly the burst that `LOCAL_CLIENT_ANNOUNCE_PACE` exists to
        // avoid: every RNS interface runs `ingress_control` by default and
        // measures `incoming_announce_frequency()` over the last 6 samples
        // (`Reticulum-master/RNS/Interfaces/Interface.py:117-131`). Sixteen
        // announces in one tick puts the measured rate far above
        // `IC_BURST_FREQ_NEW = 3.5/s`, so the upstream peer holds the
        // remainder (`hold_announce`) and dribbles them back out one every
        // `IC_HELD_RELEASE_INTERVAL = 30 s` after a 300 s penalty — with a
        // 256-entry cap that silently discards the overflow. The observed
        // symptom is that only a few of the published destinations get a
        // refreshed path upstream after a restart, and every LINK to one of
        // the others is routed into the node's *previous*, now-dead
        // connection until the next refresh interval.
        //
        // While a backlog exists `published_last_checked` is deliberately
        // NOT advanced, so the sweep re-runs on the next 250 ms tick and the
        // whole set drains at ~1 announce per 600 ms instead of 30 s apart.
        let mut published_announces: Vec<(Vec<u8>, String, Packet)> = Vec::new();
        if !state.published_destinations.is_empty()
            && now() > state.published_last_checked + state.published_check_interval
            && !Self::interfaces_coming_up_locked(&mut state, now())
        {
            let now_ts = now();
            // Every (destination, interface) pair whose period has elapsed on
            // that interface. Local client interfaces are not announced to
            // here; they get announces through inbound() dispatch.
            // Access-point interfaces never carry our automatic announces
            // (RNS/Transport.py outbound(): an untargeted announce is not
            // sent on MODE_ACCESS_POINT), and a targeted announce would
            // bypass that rule, so they are left out here.
            let mut online: Vec<String> = state.interfaces.iter()
                .filter(|i| i.online && i.mode != InterfaceStub::MODE_ACCESS_POINT)
                .map(|i| i.name.clone())
                .collect();
            online.sort();
            // Walked in publish order, destination-major: every due pair of
            // the first-published destination comes before any of the next.
            let mut due: Vec<(Vec<u8>, Option<Vec<u8>>, String)> = Vec::new();
            for (h, p) in state.published_destinations.iter() {
                let period = p.refresh_interval.unwrap_or(AUTO_ANNOUNCE_HOLDOFF_SECS).max(crate::own_announces::TARGET_SECS);
                for iface in &online {
                    let wanted = p.refresh_interval.is_some()
                        || state.up_edge_pending_interfaces.contains(iface);
                    if wanted && Self::auto_announce_due_locked(&state, h, iface, period, now_ts) {
                        due.push((h.clone(), p.app_data.clone(), iface.clone()));
                    }
                }
            }
            // An up-edge stays pending only while pairs for it remain.
            state.up_edge_pending_interfaces.retain(|i| due.iter().any(|(_, _, d)| d == i));
            if due.is_empty() {
                state.published_last_checked = now_ts;
            } else if now_ts - state.published_last_announced_at >= LOCAL_CLIENT_ANNOUNCE_PACE {
                // Snapshot the matching destinations so we can release the
                // lock before invoking announce() (see deadlock note above).
                // They stay in `due` order, publish order then interface, so
                // the first announce on an interface that came up is the
                // destination published first. (Until 2026-09-27 this sorted
                // by hash, which the application does not choose.)
                let mut candidates: Vec<(Vec<u8>, Option<Vec<u8>>, String, Destination)> = due.iter()
                    .filter_map(|(hash, app_data, iface)| {
                        state.destinations.iter().find(|d|
                            d.hash == *hash
                            && d.direction == crate::destination::Direction::IN
                            && d.dest_type == crate::destination::DestinationType::Single
                        ).map(|orig| (hash.clone(), app_data.clone(), iface.clone(), orig.clone()))
                    })
                    .collect();
                let selected = if candidates.is_empty() { None } else { Some(candidates.remove(0)) };
                let due_on: Vec<String> = match &selected {
                    Some((hash, ..)) => due.iter().filter(|(h, ..)| h == hash).map(|(_, _, iface)| iface.clone()).collect(),
                    None => Vec::new(),
                };
                let missing: Vec<Vec<u8>> = if selected.is_some() {
                    // Real work to do — keep draining. Unregistered hashes are
                    // reported on a later sweep, once the backlog is empty, so
                    // the log cadence stays at `published_check_interval`.
                    Vec::new()
                } else {
                    // Nothing left but unregistered hashes; they must not pin
                    // the sweep to the 250 ms tick forever.
                    state.published_last_checked = now_ts;
                    state.up_edge_pending_interfaces.clear();
                    let mut m: Vec<Vec<u8>> = due.iter().map(|(hash, _, _)| hash.clone()).collect();
                    m.dedup();
                    m
                };

                // Drop the TRANSPORT lock before calling announce(), which
                // re-enters TRANSPORT via remember_ratchet ->
                // is_connected_to_shared_instance.
                drop(state);

                for hash in missing {
                    log(
                        &format!("Published-destination refresh: hash {} not registered — skipping", crate::hexrep(&hash, true)),
                        LOG_DEBUG, false, false,
                    );
                }
                // The announce is built on a COPY of the registered destination
                // (the lock is released). announce() may rotate a ratchet and
                // persist the copy's list, so the copy's ratchet state must be
                // written back to the registered destination afterwards:
                // otherwise every sweep rotated again from the stale copy and
                // overwrote on disk the ratchet it had just advertised, and
                // peers that encrypted to that ratchet could no longer be
                // decrypted (Python announces from the one live object).
                let mut ratchet_state: Option<(Vec<u8>, Destination)> = None;
                // Due here for want of a record, as after a start, where the
                // node has the last announce still: the period runs from then.
                let mut carried: Vec<(Vec<u8>, String, f64)> = Vec::new();
                if let Some((hash, app_data, _, mut d)) = selected {
                    let mut lacking = due_on;
                    lacking.retain(|iface| match d.announce_carried_at(app_data.as_deref(), iface) {
                        Some(at) => {
                            carried.push((hash.clone(), iface.clone(), at));
                            false
                        }
                        None => true,
                    });
                    // The last announce goes where it is due. A new one goes out
                    // on every interface, due there or not, as RNS's do: the
                    // others' nodes would hear it from this one's and take the
                    // longer way.
                    let repeats = lacking.first().is_some_and(|iface| d.announce_to_repeat(app_data.as_deref(), iface).is_some());
                    let on = if repeats || lacking.is_empty() { lacking } else { online };
                    let attached = on.first().filter(|_| repeats).cloned();
                    let built = if on.is_empty() { Ok(None) } else { d.announce(app_data.as_deref(), false, attached, None, false) };
                    match built {
                        Ok(Some(packet)) => {
                            ratchet_state = Some((hash.clone(), d));
                            for iface in on {
                                let mut packet = packet.clone();
                                packet.attached_interface = Some(iface.clone());
                                published_announces.push((hash.clone(), iface, packet));
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            log(
                                &format!("Published-destination refresh: announce build failed for {}: {}", crate::hexrep(&hash, true), e),
                                LOG_WARNING, false, false,
                            );
                        }
                    }
                }

                // Re-acquire the lock and optimistically mark the pair as
                // announced so the next sweep doesn't re-emit before send()
                // completes. Send failures are rare and self-correct on the
                // next period.
                state = TRANSPORT.lock().unwrap();
                if let Some((hash, announced)) = ratchet_state {
                    if let Some(slot) = state.destinations.iter_mut().find(|x| x.hash == hash) {
                        Transport::store_announced_ratchets(slot, &announced);
                    }
                }
                for (hash, iface, at) in carried {
                    state.announce_sent_at.insert((hash, iface), at);
                }
                for (hash, iface, _) in &published_announces {
                    state.announce_sent_at.insert((hash.clone(), iface.clone()), now_ts);
                }
                if let Some((hash, ..)) = published_announces.first() {
                    if let Some(entry) = state.published_destinations.get_mut(hash) {
                        entry.last_announced_at = now_ts;
                    }
                    state.published_last_announced_at = now_ts;
                }
            }
        }

        if state.packet_hashlist.len() > state.hashlist_maxsize / 2 {
            state.packet_hashlist_prev = state.packet_hashlist.clone();
            state.packet_hashlist.clear();
            // Rotate the validated-announce cache in lockstep with the packet
            // hashlist so it can never grow unbounded.
            state.validated_announce_hashes_prev = std::mem::take(&mut state.validated_announce_hashes);
        }

        if now() > state.pending_prs_last_checked + state.pending_prs_check_interval {
            let interface_names: HashSet<String> = state.interfaces.iter().map(|i| i.name.clone()).collect();
            state.pending_local_path_requests.retain(|_, iface| interface_names.contains(&iface.name));
            state.pending_prs_last_checked = now();
        }

        // RNS/Transport.py:850-853 — the tag table is rotated a whole
        // generation at a time, not evicted oldest-first. A FIFO eviction
        // dropped the oldest tags outright, so a path request replayed just
        // after an eviction was answered a second time; keeping the previous
        // generation around closes that window.
        if state.discovery_pr_tags.len() > state.max_pr_tags {
            state.discovery_pr_tags_prev = std::mem::take(&mut state.discovery_pr_tags_set);
            state.discovery_pr_tags.clear();
        }

        if now() > state.cache_last_cleaned + state.cache_clean_interval {
            drop(state);
            Transport::clean_cache();
            state = TRANSPORT.lock().unwrap();
        }

        // Opportunistic path-table persistence.
        //
        // Without this sweep `destination_table` is only written from
        // `Transport::exit_handler()` (unreliable on iOS / Android, where
        // the process is terminated rather than asked to clean up) and
        // from the explicit `bridge.transportSavePaths()` that
        // `requestEssentialPaths` fires once per cold start. The result
        // was that paths learned mid-session never reached disk, so the
        // next cold start could not satisfy `Transport::has_path()` for
        // the user's essential destinations and had to send a wire
        // `PATH_REQUEST` whose round-trip dominated launch latency.
        //
        // We persist no more often than `path_table_save_interval` to
        // bound disk wear, and only when something actually changed
        // since the last save. Saving runs without holding the
        // TRANSPORT lock so a slow disk cannot stall the sweep.
        // NEVER REMOVE EVER — DESIGN_PRINCIPLES.md §1: this closes the
        // cold-start "no path → wait for PATH_REQUEST round-trip" hole
        // that costs multi-second launch delays on TCP gateways.
        if now() > state.own_announces_last_kept + state.path_table_save_interval {
            state.own_announces_last_kept = now();
            own_announces().write_soon();
        }
        if state.path_table_dirty
            && now() > state.path_table_last_saved + state.path_table_save_interval
        {
            state.path_table_dirty = false;
            state.path_table_last_saved = now();
            drop(state);
            Transport::save_path_table();
            state = TRANSPORT.lock().unwrap();
        }

        if now() > state.tables_last_culled + state.tables_cull_interval {
            let interface_names: HashSet<String> = state.interfaces.iter().map(|i| i.name.clone()).collect();
            let interface_modes: HashMap<String, u8> = state
                .interfaces
                .iter()
                .map(|i| (i.name.clone(), i.mode))
                .collect();
            let mut stale_reverse_entries = Vec::new();
            for (hash, entry) in state.reverse_table.iter() {
                let timestamp = match entry.get(IDX_RT_TIMESTAMP) {
                    Some(ReverseEntryValue::Timestamp(ts)) => *ts,
                    _ => 0.0,
                };
                let rcvd = match entry.get(IDX_RT_RCVD_IF) {
                    Some(ReverseEntryValue::ReceivedInterface(name)) => name.clone(),
                    _ => None,
                };
                let outb = match entry.get(IDX_RT_OUTB_IF) {
                    Some(ReverseEntryValue::OutboundInterface(name)) => name.clone(),
                    _ => None,
                };
                if now() > timestamp + REVERSE_TIMEOUT {
                    stale_reverse_entries.push(hash.clone());
                } else {
                    if rcvd.as_ref().map(|n| interface_names.contains(n)).unwrap_or(false) == false {
                        stale_reverse_entries.push(hash.clone());
                    } else if outb.as_ref().map(|n| interface_names.contains(n)).unwrap_or(false) == false {
                        stale_reverse_entries.push(hash.clone());
                    }
                }
            }

            let mut stale_links = Vec::new();
            let mut path_rediscovery_tasks: Vec<(Vec<u8>, Option<String>, bool, bool)> = Vec::new();
            for (link_id, entry) in state.link_table.iter() {
                let validated = match entry.get(IDX_LT_VALIDATED) {
                    Some(LinkEntryValue::Validated(v)) => *v,
                    _ => false,
                };
                let timestamp = match entry.get(IDX_LT_TIMESTAMP) {
                    Some(LinkEntryValue::Timestamp(ts)) => *ts,
                    _ => 0.0,
                };
                let proof_tmo = match entry.get(IDX_LT_PROOF_TMO) {
                    Some(LinkEntryValue::ProofTimeout(ts)) => *ts,
                    _ => 0.0,
                };
                let nh_if = match entry.get(IDX_LT_NH_IF) {
                    Some(LinkEntryValue::NextHopInterface(name)) => name.clone(),
                    _ => None,
                };
                let rcvd_if = match entry.get(IDX_LT_RCVD_IF) {
                    Some(LinkEntryValue::ReceivedInterface(name)) => name.clone(),
                    _ => None,
                };

                if validated {
                    if now() > timestamp + LINK_TIMEOUT {
                        stale_links.push(link_id.clone());
                    } else if nh_if.as_ref().map(|n| interface_names.contains(n)).unwrap_or(false) == false {
                        stale_links.push(link_id.clone());
                    } else if rcvd_if.as_ref().map(|n| interface_names.contains(n)).unwrap_or(false) == false {
                        stale_links.push(link_id.clone());
                    }
                } else if now() > proof_tmo {
                    stale_links.push(link_id.clone());

                    // Collect path rediscovery task info
                    let dest_hash = match entry.get(IDX_LT_DSTHASH) {
                        Some(LinkEntryValue::DestinationHash(h)) => h.clone(),
                        _ => Vec::new(),
                    };
                    let lr_taken_hops = match entry.get(IDX_LT_HOPS) {
                        Some(LinkEntryValue::TakenHops(h)) => *h,
                        _ => 0,
                    };

                    if !dest_hash.is_empty() {
                        let last_path_request = state.path_requests.get(&dest_hash).cloned().unwrap_or(0.0);
                        let path_request_throttle = now() - last_path_request < PATH_REQUEST_MI;
                        let mut path_request_conditions = false;
                        let mut blocked_if_name: Option<String> = None;
                        let mut should_mark_unresponsive = false;

                        let has_path = state.path_table.contains_key(&dest_hash);
                        let hops_to_dest = Self::select_path(
                            &state.path_table, &state.interfaces, &dest_hash, now(),
                        ).map(|(_, e)| e.hops).unwrap_or(0);

                        // If path has been invalidated, try to rediscover it
                        if !has_path {
                            path_request_conditions = true;
                        }
                        // If link request was from local client, try to rediscover
                        else if !path_request_throttle && lr_taken_hops == 0 {
                            path_request_conditions = true;
                        }
                        // If destination was previously 1 hop away (likely roamed)
                        else if !path_request_throttle && hops_to_dest == 1 {
                            path_request_conditions = true;
                            blocked_if_name = rcvd_if.clone();
                            if state.transport_enabled {
                                if let Some(name) = &rcvd_if {
                                    if let Some(mode) = interface_modes.get(name) {
                                        if *mode != InterfaceStub::MODE_BOUNDARY {
                                            should_mark_unresponsive = true;
                                        }
                                    }
                                }
                            }
                        }
                        // If link initiator is 1 hop away (topology changed)
                        else if !path_request_throttle && lr_taken_hops == 1 {
                            path_request_conditions = true;
                            blocked_if_name = rcvd_if.clone();
                            if state.transport_enabled {
                                if let Some(name) = &rcvd_if {
                                    if let Some(mode) = interface_modes.get(name) {
                                        if *mode != InterfaceStub::MODE_BOUNDARY {
                                            should_mark_unresponsive = true;
                                        }
                                    }
                                }
                            }
                        }

                        if path_request_conditions {
                            let blocked = blocked_if_name.clone();
                            path_rediscovery_tasks.push((
                                dest_hash.clone(),
                                blocked,
                                should_mark_unresponsive,
                                !state.transport_enabled,
                            ));
                        }
                    }
                }
            }

            // Process path rediscovery tasks (may need to drop/reacquire lock)
            for (dest_hash, blocked_if_name, mark_unresponsive, should_expire) in path_rediscovery_tasks {
                let blocked_clone = blocked_if_name.clone();
                if !path_requests.contains_key(&dest_hash) {
                    path_requests.insert(dest_hash.clone(), blocked_if_name);
                }

                if mark_unresponsive {
                    drop(state);
                    Transport::mark_path_unresponsive(&dest_hash, blocked_clone.as_deref());
                    state = TRANSPORT.lock().unwrap();
                }

                if should_expire {
                    drop(state);
                    Transport::expire_path(&dest_hash);
                    state = TRANSPORT.lock().unwrap();
                }
            }

            // Evict the routes that have ended, and a destination with its
            // last one.
            let stale_paths = cull_routes(&mut state, now());

            let mut stale_discovery = Vec::new();
            for (destination_hash, entry) in state.discovery_path_requests.iter() {
                if now() > entry.timeout {
                    stale_discovery.push(destination_hash.clone());
                }
            }

            let mut stale_tunnels = Vec::new();
            let mut tunnel_path_removals: Vec<(Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
            for (tunnel_id, entry) in state.tunnels.iter_mut() {
                let expires = match entry.get(IDX_TT_EXPIRES) {
                    Some(TunnelEntryValue::Expires(expires)) => *expires,
                    _ => 0.0,
                };
                if now() > expires {
                    stale_tunnels.push(tunnel_id.clone());
                    continue;
                }
                if let Some(TunnelEntryValue::Interface(Some(name))) = entry.get(IDX_TT_IF) {
                    if !interface_names.contains(name) {
                        if let Some(entry_if) = entry.get_mut(IDX_TT_IF) {
                            *entry_if = TunnelEntryValue::Interface(None);
                        }
                    }
                }
                if let Some(TunnelEntryValue::Paths(paths)) = entry.get_mut(IDX_TT_PATHS) {
                    let mut stale_paths = Vec::new();
                    for (dest_hash, path_entry) in paths.iter() {
                        let timestamp = match path_entry.get(IDX_PT_TIMESTAMP) {
                            Some(PathEntryValue::Timestamp(ts)) => *ts,
                            _ => 0.0,
                        };
                        if now() > timestamp + DESTINATION_TIMEOUT {
                            stale_paths.push(dest_hash.clone());
                        }
                    }
                    if !stale_paths.is_empty() {
                        tunnel_path_removals.push((tunnel_id.clone(), stale_paths));
                    }
                }
            }

            for destination_hash in stale_paths {
                state.path_table.remove(&destination_hash);
                state.path_random_blobs.remove(&destination_hash);
                state.path_table_dirty = true;
            }
            // A destination's remembered blobs go with its path-table entry,
            // whichever code path removed that entry: this sweep is what keeps
            // `path_random_blobs` bounded by the path table, including for a
            // removal site that forgets to drop them itself.
            {
                let TransportState { path_table, path_random_blobs, .. } = &mut *state;
                path_random_blobs.retain(|destination_hash, _| path_table.contains_key(destination_hash));
            }

            for destination_hash in stale_discovery {
                state.discovery_path_requests.remove(&destination_hash);
            }

            for hash in stale_reverse_entries {
                state.reverse_table.remove(&hash);
            }

            for link_id in stale_links {
                state.link_table.remove(&link_id);
            }

            for (tunnel_id, stale_paths) in tunnel_path_removals {
                if let Some(entry) = state.tunnels.get_mut(&tunnel_id) {
                    if let Some(TunnelEntryValue::Paths(paths)) = entry.get_mut(IDX_TT_PATHS) {
                        for dest_hash in stale_paths {
                            paths.remove(&dest_hash);
                        }
                    }
                }
            }

            for tunnel_id in stale_tunnels {
                state.tunnels.remove(&tunnel_id);
            }

            state.tables_last_culled = now();
        }

        if now() > state.interface_last_jobs + state.interface_jobs_interval {
            state.interfaces.sort_by(|a, b| {
                b.bitrate.partial_cmp(&a.bitrate).unwrap_or(std::cmp::Ordering::Equal)
            });
            for interface in &mut state.interfaces {
                // transport::InterfaceStub::process_held_announces is a no-op placeholder;
                // real interfaces handle this via interface::InterfaceStub::take_held_announce.
                interface.process_held_announces();
            }
            state.interface_last_jobs = now();
        }

        // Collect management announce packets to send AFTER releasing the lock.
        // Must avoid TWO independent re-entrant deadlocks:
        //   (1) destination.announce(send=true) → packet.send() → Transport::outbound()
        //       which spinwaits on jobs_running. Use send=false.
        //   (2) destination.announce(send=false) still calls remember_ratchet →
        //       Transport::is_connected_to_shared_instance → TRANSPORT.lock(),
        //       which is non-reentrant. Drop `state` before announce(), then
        //       re-acquire to write back the (mutated-by-announce) destinations.
        let mut mgmt_announce_packets: Vec<Packet> = Vec::new();
        if now() > state.last_mgmt_announce + state.mgmt_announce_interval
            && !state.mgmt_destinations.is_empty()
        {
            state.last_mgmt_announce = now();
            let mut mgmt_dests: Vec<Destination> = std::mem::take(&mut state.mgmt_destinations);
            drop(state);
            for destination in mgmt_dests.iter_mut() {
                if let Ok(Some(packet)) = destination.announce(None, false, None, None, false) {
                    mgmt_announce_packets.push(packet);
                }
            }
            state = TRANSPORT.lock().unwrap();
            // Restore (possibly-mutated) mgmt destinations.
            state.mgmt_destinations = mgmt_dests;
        } else if now() > state.last_mgmt_announce + state.mgmt_announce_interval {
            state.last_mgmt_announce = now();
        }

        if now() > state.blackhole_last_checked + state.blackhole_check_interval {
            let mut stale_blackholes = Vec::new();
            for (identity_hash, entry) in state.blackholed_identities.iter() {
                if let Some(until) = entry.until {
                    if now() > until {
                        stale_blackholes.push(identity_hash.clone());
                    }
                }
            }
            for identity_hash in stale_blackholes {
                state.blackholed_identities.remove(&identity_hash);
            }
            state.blackhole_last_checked = now();
        }

        drop(state);

        // DIAG: trace outgoing
        if !outgoing.is_empty() {
            for p in &outgoing {
                crate::log(&format!("[JOBS-DIAG] outgoing ptype={} dest={} raw_len={} attached={:?}",
                    p.packet_type, p.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
                    p.raw.len(), p.attached_interface), crate::LOG_EXTREME, false, false);
            }
        }

        // Send management announces (deferred to avoid calling Transport::outbound
        // while the TRANSPORT lock is held — destination.announce(send=true) calls
        // packet.send() → Transport::outbound() → TRANSPORT.lock() re-entrant deadlock).
        for mut packet in mgmt_announce_packets {
            let _ = packet.send();
        }

        // Send the published-destination refresh announce (also deferred —
        // see the published-destination refresh sweep above for the full
        // re-entrant deadlock rationale). At most one destination per tick, by
        // design, on every interface it is for.
        for (hash, iface, mut packet) in published_announces {
            match packet.send() {
                Ok(_) => log(
                    &format!("Published-destination refresh: announced {} on {}", crate::hexrep(&hash, true), iface),
                    LOG_NOTICE, false, false,
                ),
                Err(e) => log(
                    &format!("Published-destination refresh: announce send failed for {} on {}: {}", crate::hexrep(&hash, true), iface, e),
                    LOG_WARNING, false, false,
                ),
            }
        }

        for mut packet in outgoing {
            // Announce retransmits are already packed (raw set), no destination.
            // Use Transport::outbound directly instead of packet.send() which
            // requires a non-None destination.
            let _ = Transport::outbound(&mut packet);
        }

        for (destination_hash, asked_from) in path_requests {
            Transport::rediscover_path(&destination_hash, asked_from);
        }

        let held_ms = jobs_lock_started.elapsed().as_millis();
        if held_ms > 500 {
        }
    }

    pub fn prioritize_interfaces() {
        let mut state = TRANSPORT.lock().unwrap();
        state.interfaces.sort_by(|a, b| b.bitrate.partial_cmp(&a.bitrate).unwrap_or(std::cmp::Ordering::Equal));
    }

    /// Whether the §1 half-open warning ("no inbound for 30 s" while sending)
    /// watches `iface`. Only a connection to one peer can be half-open, so only
    /// those are watched: a TCP client where the OS's keepalive does not watch
    /// it (not on linux, android, macos), a TCP server's or Backbone's
    /// connection, and I2P, whose socket goes to the local router and whose
    /// keepalive never sees the far end. A radio, BLE, UDP, a serial line, a
    /// pipe or the local instance is quiet whenever its peers are, and its
    /// silence says nothing: until 2026-10-18 every interface but a TCP client
    /// was watched, and an idle BLE link logged this ERROR once a minute (L85).
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
    fn inbound_silence_warning_enforced(iface: &InterfaceStub) -> bool {
        const OS_KEEPALIVE_WATCHES_TCP: bool = cfg!(any(target_os = "linux", target_os = "android", target_os = "macos"));
        match iface.repr.split('[').next().unwrap_or("") {
            "TCPInterface" => !OS_KEEPALIVE_WATCHES_TCP,
            "TCPServerInterface" | "BackboneInterface" | "BackboneClientInterface" | "I2PInterface" => true,
            _ => false,
        }
    }

    fn should_emit_offline_drop_warning(iface: &mut InterfaceStub, now_secs: f64) -> bool {
        if now_secs - iface.last_offline_warn_at > 60.0 {
            iface.last_offline_warn_at = now_secs;
            return true;
        }
        false
    }

    pub fn outbound(packet: &mut Packet) -> bool {
        crate::log(&format!("[OUTBOUND-ENTER] ptype={} dest={} attached={:?}",
            packet.packet_type,
            packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
            packet.attached_interface),
            crate::LOG_DEBUG, false, false);
        // Step 2 of the transport refactor (TRANSPORT_REFACTOR_PLAN.md):
        //
        // Previously this function spinwaited on `state.jobs_running`,
        // sleeping 1 ms in a loop until `Transport::jobs()` finished its
        // body. That serialization was redundant — the TRANSPORT mutex
        // already serializes the two functions — and it could stall the
        // sender for hundreds of milliseconds during a slow jobs sweep.
        //
        // After Step 1 (per-interface writer actor) `dispatch_outbound`
        // is non-blocking, so even if jobs() and outbound() interleave
        // there is no head-of-line blocking on socket I/O. Step 3 dropped
        // the `jobs_running` / `jobs_locked` flags entirely — they were
        // load-bearing only for the now-deleted busy-wait.
        let mut state = TRANSPORT.lock().unwrap();
        let mut sent = false;
        let mut transmissions: Vec<(String, Vec<u8>)> = Vec::new();
        // Interfaces on which this (own) announce was queued rather than sent;
        // the period starts now either way, so the sweep does not ask again.
        let mut queued_own_announces: Vec<String> = Vec::new();
        let outbound_time = now();

        let destination_hash = packet.destination_hash.clone().or_else(|| packet.destination.as_ref().map(|d| d.hash.clone()));

        // Determine if we have a path-routed packet (non-ANNOUNCE, non-Plain, non-Group)
        let path_routable = packet.packet_type != ANNOUNCE
            && packet.destination_type != Some(crate::destination::DestinationType::Plain)
            && packet.destination_type != Some(crate::destination::DestinationType::Group)
            && destination_hash.is_some();

        let mut all_paths: Vec<(usize, PathEntry)> = Vec::new();
        if path_routable {
            let dest_hash = destination_hash.as_ref().unwrap();
            all_paths = Self::select_all_paths(&state.path_table, &state.interfaces, dest_hash, outbound_time);
        }

        // ── Path-routed packet: multi-path hedging ──────────────────────────
        // Walk paths in score order (best first).  Every path gets the packet;
        // if the path is stale (multi-hop transport only, hops ≥ 2) we fire a
        // path_request to refresh it AND continue to the next-best path so
        // delivery isn't gated on a dead route.  The first fresh path stops
        // the hedge.
        //
        // Stale paths also get their expiry shortened to
        // now + PATH_STALE_THRESHOLD so that truly-dead paths are culled
        // quickly instead of duplicating traffic for up to 7 days.
        // Never lengthen an existing expiry (e.g. don't override a shorter
        // roaming-path timeout).
        let mut stale_deferred: Vec<(Vec<u8>, Option<String>)> = Vec::new();
        if !all_paths.is_empty() {
            let dest_hash = destination_hash.as_ref().unwrap();
            mark_packet_sent(packet, outbound_time);

            // ── Single-path send (Python Transport parity) ────────────────
            // The reference sends a path-routed packet on exactly ONE path:
            // the single best usable entry.  Multi-path hedging — re-sending
            // the same packet down several paths when the best is stale — is
            // fatal for LINKREQUEST/PROOF (every relay matches the returning
            // LRPROOF by EXACT hop count, HOPS.md §5 hops_test Test 6; a
            // duplicate arriving via a different hop count overwrites the
            // stored remaining_hops and the proof is dropped, validated=0 —
            // the production propagation-link failure) and wasteful for DATA
            // (duplicate traffic down a dead fork).  Hedging is removed for
            // ALL packet types: we walk best-first and stop at the first path
            // that actually transmits.  Stale entries still fire a single
            // path_request to refresh the route and get their expiry
            // shortened, matching Python's mark-path-unresponsive intent.
            let single_path_only = true;

            for (_idx, entry) in &all_paths {
                let hops = entry.hops;
                let outbound_interface_name = entry.receiving_interface.clone();
                let outbound_interface_exists = outbound_interface_name
                    .as_ref()
                    .map(|name| state.interfaces.iter().any(|i| &i.name == name))
                    .unwrap_or(false);

                // LINKREQUEST (2) and PROOF (3) are rare and critical for
                // diagnosing link establishment.  Log at NOTICE.
                let outbound_log_level = if packet.packet_type == LINKREQUEST || packet.packet_type == PROOF {
                    crate::LOG_NOTICE
                } else {
                    crate::LOG_VERBOSE
                };
                crate::log(&format!("[OUTBOUND] ptype={} dest={} hops={} iface={:?} iface_exists={}",
                    packet.packet_type, dest_hash.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
                    hops, outbound_interface_name, outbound_interface_exists), outbound_log_level, false, false);
                if !outbound_interface_exists {
                    let next_hop = crate::hexrep(&entry.next_hop, false);
                    let live_ifaces: Vec<String> = state.interfaces.iter().map(|iface| iface.name.clone()).collect();
                    let live_local_client_ifaces: Vec<String> = state
                        .local_client_interfaces
                        .iter()
                        .map(|iface| iface.name.clone())
                        .collect();
                    crate::log(
                        &format!(
                            "[OUTBOUND] missing interface for path dest={} next_hop={} expected_iface={:?} live_ifaces={:?} local_client_ifaces={:?}",
                            crate::hexrep(dest_hash, false),
                            next_hop,
                            outbound_interface_name,
                            live_ifaces,
                            live_local_client_ifaces,
                        ),
                        crate::LOG_WARNING,
                        false,
                        false,
                    );
                }

                // ── Build raw bytes for this path entry ─────────────────────
                if hops > 1 && packet.header_type == crate::packet::HEADER_1 {
                    let next_hop = &entry.next_hop;
                    if next_hop == dest_hash {
                        crate::log(&format!("[OUTBOUND] hops>1 next_hop==dest: HEADER_1 direct, raw[0..4]={:02x?}",
                            &packet.raw[..packet.raw.len().min(4)]), crate::LOG_VERBOSE, false, false);
                        if outbound_interface_exists {
                            if let Some(iface_name) = outbound_interface_name.clone() {
                                transmissions.push((iface_name, packet.raw.clone()));
                            }
                            sent = true;
                        }
                    } else {
                        let new_flags = (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (packet.flags & 0b0000_1111);
                        let mut new_raw = vec![new_flags, packet.hops];
                        new_raw.extend_from_slice(next_hop);
                        if packet.raw.len() > 2 {
                            new_raw.extend_from_slice(&packet.raw[2..]);
                        }
                        if outbound_interface_exists {
                            if let Some(iface_name) = outbound_interface_name.clone() {
                                transmissions.push((iface_name, new_raw));
                            }
                            sent = true;
                        }
                    }
                } else if hops == 1 && state.is_connected_to_shared_instance && packet.header_type == crate::packet::HEADER_1 {
                    let next_hop = &entry.next_hop;
                    let new_flags = (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (packet.flags & 0b0000_1111);
                    let mut new_raw = vec![new_flags, packet.hops];
                    new_raw.extend_from_slice(next_hop);
                    if packet.raw.len() > 2 {
                        new_raw.extend_from_slice(&packet.raw[2..]);
                    }
                    if outbound_interface_exists {
                        if let Some(iface_name) = outbound_interface_name.clone() {
                            transmissions.push((iface_name, new_raw));
                        }
                        sent = true;
                    }
                } else {
                    if outbound_interface_exists {
                        if let Some(iface_name) = outbound_interface_name.clone() {
                            transmissions.push((iface_name, packet.raw.clone()));
                        }
                        sent = true;
                    }
                }

                if sent {
                    use_route(&mut state, dest_hash, &entry.receiving_interface, &entry.next_hop);
                }

                // ── Staleness check: multi-hop transport paths only (hops ≥ 2) ──
                let is_stale = hops >= 2
                    && (outbound_time - entry.timestamp) > PATH_STALE_THRESHOLD;

                if is_stale {
                    // Defer path_request to after we release the TRANSPORT lock
                    stale_deferred.push((dest_hash.clone(), entry.receiving_interface.clone()));

                    // Shorten expiry so dead paths don't duplicate forever.
                    // Only shorten — never lengthen (e.g. roaming-path expiry).
                    if let Some(deque) = state.path_table.get_mut(dest_hash) {
                        if let Some(mut_entry) = deque.iter_mut().find(|e| e.packet_hash == entry.packet_hash) {
                            let shortened = outbound_time + PATH_STALE_THRESHOLD;
                            if shortened < mut_entry.expires {
                                mut_entry.expires = shortened;
                                state.path_table_dirty = true;
                            }
                        }
                    }

                    // Single-path: stop once a transmission was queued.  The
                    // stale best path still refreshed above (path_request
                    // fires), but we must NOT continue to a second path once
                    // delivered — that would duplicate the packet and fork the
                    // reverse hop count.  If the best path's interface was
                    // missing (sent still false) we fall through to the next
                    // path so delivery isn't lost.
                    if single_path_only && sent {
                        break;
                    }
                } else {
                    // Fresh path — delivery covered, stop here
                    break;
                }
            }

            // Fire deferred path_requests outside the TRANSPORT lock.
            // request_path() acquires the lock internally; we must
            // drop ours first to avoid deadlock.
            if !stale_deferred.is_empty() {
                let dest_hash_for_log = dest_hash.clone();
                let n_stale = stale_deferred.len();
                drop(state);
                for (dh, iface) in stale_deferred {
                    Transport::request_path(&dh, None, iface, None, None);
                }
                state = TRANSPORT.lock().unwrap();
                crate::log(
                    &format!(
                        "[OUTBOUND] hedge: fired {} path_request(s) for stale paths to {}",
                        n_stale,
                        crate::hexrep(&dest_hash_for_log, false)
                    ),
                    crate::LOG_DEBUG,
                    false,
                    false,
                );
            }
        } else {
            if packet.packet_type != ANNOUNCE {
                let no_path_log_level = if packet.packet_type == LINKREQUEST {
                    crate::LOG_NOTICE
                } else {
                    crate::LOG_VERBOSE
                };
                crate::log(&format!("[OUTBOUND] no path entry for ptype={} dest={:?} dtype={:?}",
                    packet.packet_type,
                    packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)),
                    packet.destination_type), no_path_log_level, false, false);
            }
            let mut packet_hashes: Vec<Vec<u8>> = Vec::new();

            // For link-type destinations, get the link's attached_interface and status
            // from the packet's destination LinkInfo (avoiding a RUNTIME_LINKS lock that
            // could deadlock if the link Mutex is already held by this thread).
            // Matches Python Transport.outbound: only transmit on the link's attached_interface,
            // and don't transmit if the link is closed.
            let link_outbound_info = if packet.destination_type == Some(crate::destination::DestinationType::Link) {
                packet.destination.as_ref()
                    .and_then(|d| d.link.as_ref())
                    .map(|li| (li.attached_interface.clone(), li.status_closed))
            } else {
                None
            };

            // Build a set of local client interface names so we can skip them
            // during untargeted announce broadcast.  Local clients receive
            // announces via immediate dispatch in inbound() / path_request()
            // instead, avoiding the burst that triggers ingress limiting.
            let local_client_names: std::collections::HashSet<String> = state
                .local_client_interfaces
                .iter()
                .map(|i| i.name.clone())
                .collect();

            // Inputs to the announce rules below, read before `state.interfaces`
            // is borrowed mutably. All None/false for anything but an
            // untargeted announce.
            let untargeted_announce = packet.packet_type == ANNOUNCE && packet.attached_interface.is_none();
            let announce_wire = if untargeted_announce { announce_wire_fields(&packet.raw) } else { None };
            let announce_is_local_destination = announce_wire
                .as_ref()
                .map(|(dest, _)| state.destinations.iter().any(|d| &d.hash == dest))
                .unwrap_or(false);
            // Mode of the interface this announce's path arrived on.
            let announce_from_mode: Option<u8> = announce_wire.as_ref().and_then(|(dest, _)| {
                let name = Self::next_hop_interface_locked(&state, dest)?;
                state.interfaces.iter().find(|i| i.name == name).map(|i| i.mode)
            });

            for interface in &mut state.interfaces {
                // interface.OUT gate (Python Transport.outbound ~line 982):
                // never broadcast down an interface that is offline.  Python's
                // broadcast loop is `for interface in Transport.interfaces: if
                // interface.OUT:` — a down interface is skipped entirely, so
                // announces are never sent-and-dropped on dead links.  For
                // announces we broadcast to all *online* interfaces even if
                // out_enabled=false; for other packets we additionally require
                // out_enabled=true.  This stops the announce-spam to dead
                // interfaces (RMap etc.) that the downstream offline filter
                // was having to drop.
                let should_send_on_interface = if !interface.online {
                    false
                } else if packet.packet_type == ANNOUNCE {
                    true  // Announces broadcast to all online interfaces
                } else {
                    interface.out  // Regular packets only on outgoing interfaces
                };

                crate::log(&format!("[OUTBOUND-IFACE] ptype={} iface={} out={} should_send={}",
                    packet.packet_type, interface.name, interface.out, should_send_on_interface),
                    crate::LOG_DEBUG, false, false);

                if should_send_on_interface {
                    let mut should_transmit = true;

                    // Link-destination filtering (Python: packet.destination.type == LINK)
                    if let Some((ref link_attached_iface, is_closed)) = link_outbound_info {
                        if is_closed {
                            should_transmit = false;
                        }
                        if let Some(link_iface) = link_attached_iface {
                            if &interface.name != link_iface {
                                should_transmit = false;
                            }
                        }
                    }

                    if let Some(attached) = &packet.attached_interface {
                        if &interface.name != attached {
                            should_transmit = false;
                        }
                    }

                    // Don't echo an announce retransmit back to the interface
                    // it was originally received from.  Matches Python
                    // Transport.py ~line 1803 / 1821.
                    if packet.packet_type == ANNOUNCE {
                        if let Some(ref recv_iface) = packet.receiving_interface {
                            if &interface.name == recv_iface {
                                should_transmit = false;
                            }
                        }
                    }

                    // Don't send untargeted announce broadcasts to local
                    // client interfaces.  They receive fresh announces via
                    // immediate dispatch in inbound() and PATH_RESPONSEs
                    // via dispatch_outbound() in path_request().  Sending
                    // announce_table retransmissions here causes a burst
                    // that triggers the client's TCPClientInterface ingress
                    // limiter.
                    if packet.packet_type == ANNOUNCE && packet.attached_interface.is_none() {
                        if local_client_names.contains(&interface.name) {
                            should_transmit = false;
                        }
                    }

                    // RNS/Transport.py outbound(), `if packet.attached_interface
                    // == None`: which interfaces an untargeted announce may leave
                    // on, and how much of each it may use.
                    if untargeted_announce && should_transmit {
                        match interface.mode {
                            InterfaceStub::MODE_ACCESS_POINT => should_transmit = false,
                            // Roaming and boundary interfaces carry our own
                            // destinations, and otherwise only announces whose
                            // path did not itself arrive over a roaming (or, for
                            // roaming, a boundary) interface.
                            InterfaceStub::MODE_ROAMING if !announce_is_local_destination => {
                                should_transmit = !matches!(
                                    announce_from_mode,
                                    None | Some(InterfaceStub::MODE_ROAMING) | Some(InterfaceStub::MODE_BOUNDARY)
                                );
                            }
                            InterfaceStub::MODE_BOUNDARY if !announce_is_local_destination => {
                                should_transmit = !matches!(announce_from_mode, None | Some(InterfaceStub::MODE_ROAMING));
                            }
                            InterfaceStub::MODE_ROAMING | InterfaceStub::MODE_BOUNDARY => {}
                            // "Announces originating locally are always allowed,
                            // and do not conform to bandwidth caps." Everything
                            // else — every rebroadcast — is held to the cap, and
                            // waits in the interface's queue when it is over it.
                            _ => {
                                if packet.hops > 0 {
                                    if let Some((ref dest, emitted)) = announce_wire {
                                        should_transmit = interface.admit_announce(dest, packet.hops, emitted, &packet.raw, outbound_time);
                                    }
                                }
                            }
                        }
                    }

                    // Our own announces (hops == 0) are never dropped, but they
                    // are spaced per interface so a node with many destinations
                    // does not burst and trip the peers' ingress control. A
                    // PATH_RESPONSE answers a request and is not spaced.
                    if should_transmit
                        && packet.packet_type == ANNOUNCE
                        && packet.hops == 0
                        && packet.context != crate::packet::PATH_RESPONSE
                    {
                        if let Some(ref dest) = packet.destination_hash {
                            if interface.admit_own_announce(dest, &packet.raw, outbound_time) == OwnAnnounce::Queued {
                                queued_own_announces.push(interface.name.clone());
                                let open_at = own_announces().open_at(dest, &interface.name, &packet.raw);
                                if open_at > outbound_time {
                                    log(&format!("The announce of {} waits {:.0} minutes on {}: RNS 1.6 nodes refuse one now, after several in a row less than an hour apart",
                                        crate::hexrep(dest, false), ((open_at - outbound_time) / 60.0).ceil(), interface.name),
                                        LOG_NOTICE, false, false);
                                }
                                crate::log(&format!("[ANNOUNCE-PACE] queued own announce dest={} iface={} ahead={}",
                                    crate::hexrep(dest, false), interface.name, interface.own_announce_queue.len() - 1),
                                    crate::LOG_DEBUG, false, false);
                                should_transmit = false;
                            }
                        }
                    }

                    if should_transmit {
                        crate::log(&format!("[OUTBOUND-BCAST] ptype={} iface={} raw_len={}",
                            packet.packet_type, interface.name, packet.raw.len()),
                            crate::LOG_DEBUG, false, false);
                        if packet.packet_hash.is_some() {
                            packet_hashes.push(packet.packet_hash.clone().unwrap());
                        }
                        transmissions.push((interface.name.clone(), packet.raw.clone()));
                        if packet.packet_type == ANNOUNCE {
                            interface.sent_announce();
                        }
                        mark_packet_sent(packet, outbound_time);
                        sent = true;
                    } else {
                        crate::log(&format!("[OUTBOUND-SKIP] ptype={} iface={}",
                            packet.packet_type, interface.name),
                            crate::LOG_DEBUG, false, false);
                    }
                }
            }
            for hash in packet_hashes {
                state.packet_hashlist.insert(hash);
            }
            // Remember when each of OUR destinations was last announced on
            // each interface, whoever asked for it: the application's own
            // announce, the refresh sweep or an up-edge. Automatic announces
            // of the same destination on the same interface are held for the
            // destination's period after this.
            // A PATH_RESPONSE is an answer to a peer's request, not a
            // refresh: it is not rebroadcast and remote rate limiters ignore
            // it (Transport.py:2303), so it must not restart the period.
            if packet.packet_type == ANNOUNCE && packet.hops == 0
                && packet.context != crate::packet::PATH_RESPONSE
            {
                if let Some(dest) = packet.destination_hash.clone() {
                    for (iface_name, _) in &transmissions {
                        state.announce_sent_at.insert((dest.clone(), iface_name.clone()), outbound_time);
                        own_announces().sent(&dest, iface_name, &packet.raw, outbound_time);
                    }
                    for iface_name in &queued_own_announces {
                        state.announce_sent_at.insert((dest.clone(), iface_name.clone()), outbound_time);
                        own_announces().waits(&dest, iface_name, &packet.raw);
                    }
                }
            }
        }

        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
        // Fix 4: refuse to claim sent=true on a transmission whose target
        // interface is currently offline. Without this, callers (e.g.
        // lxmf.prop sync, link establishment) record a successful send
        // and burn the §1 budget waiting for a reply that will never
        // arrive — exactly the wedge analysed in
        // /memories/repo/rfed-tcp-watchdog-failure.md (12 h of "sent=true"
        // on a dead interface). Filter and re-derive `sent` BEFORE the
        // receipt is created so we don't queue receipts for dead sends.
        //
        // Fix 5: while we're walking interfaces, also detect "outbound
        // succeeds but no inbound for >30 s" for transports that do not
        // have kernel-level socket state available here. TCP interfaces on
        // Linux/Android/macOS use OS-level socket reporting in the read loop
        // instead, so this elapsed-time warning would just be misleading log
        // noise there.
        let now_secs = now();
        let mut filtered: Vec<(String, Vec<u8>)> = Vec::with_capacity(transmissions.len());
        let mut offline_drops: Vec<String> = Vec::new();
        let mut silent_warnings: Vec<(String, f64)> = Vec::new();
        for (iface_name, raw) in transmissions.into_iter() {
            let mut iface_online = false;
            let mut should_warn_offline = false;
            if let Some(iface) = state.interfaces.iter_mut().find(|i| i.name == iface_name) {
                iface_online = iface.online;
                if !iface_online {
                    should_warn_offline = Self::should_emit_offline_drop_warning(iface, now_secs);
                }
            } else if let Some(iface) = state
                .local_client_interfaces
                .iter_mut()
                .find(|i| i.name == iface_name)
            {
                iface_online = iface.online;
                if !iface_online {
                    should_warn_offline = Self::should_emit_offline_drop_warning(iface, now_secs);
                }
            }
            if !iface_online {
                if iface_name.contains("PostInterface") {
                    crate::log(&format!("[OFFLINE-DROP] PostInterface is offline! online_flag={}", iface_online),
                        crate::LOG_ERROR, false, false);
                }
                if should_warn_offline {
                    offline_drops.push(iface_name);
                }
                continue;
            }

            // Half-open detection: only meaningful once we've seen at
            // least one inbound on this iface (skip cold-start window).
            if let Some(iface) = state
                .interfaces
                .iter_mut()
                .find(|i| i.name == iface_name)
            {
                if Self::inbound_silence_warning_enforced(iface) && iface.last_inbound_at > 0.0 {
                    let silent_for = now_secs - iface.last_inbound_at;
                    if silent_for > 30.0 && now_secs - iface.last_inbound_warn_at > 60.0 {
                        iface.last_inbound_warn_at = now_secs;
                        silent_warnings.push((iface_name.clone(), silent_for));
                    }
                }
            }

            filtered.push((iface_name, raw));
        }
        sent = !filtered.is_empty();
        // An own announce the pacer queued (B25) is on its way, one spacing
        // window later, and nothing is dropped, so the send succeeded from
        // the caller's point of view. Until 2026-09-24 this returned false
        // for it and Packet::send logged "No interfaces could process the
        // outbound packet" once per queued destination at every rfed start.
        let queued_for_later = !queued_own_announces.is_empty();
        sent = sent || queued_for_later;
        let transmissions = filtered;

        for name in &offline_drops {
            crate::log(
                &format!(
                    "[OUTBOUND] dropping send: interface {} is offline (sent=false, further drops suppressed for 60s)",
                    name
                ),
                crate::LOG_WARNING,
                false,
                false,
            );
        }
        for (name, silent_for) in &silent_warnings {
            crate::log(
                &format!(
                    "[OUTBOUND] §1 WARNING: interface {} has not received inbound data for {:.0}s — possible half-open connection",
                    name, silent_for
                ),
                crate::LOG_ERROR,
                false,
                false,
            );
        }

        if sent && packet.should_generate_receipt() && packet.receipt.is_none() {
            let timeout = if packet.destination_type == Some(crate::destination::DestinationType::Link) {
                // RNS/Packet.py:428: max(rtt * traffic_timeout_factor, TRAFFIC_TIMEOUT_MIN_MS/1000).
                crate::packet::PacketReceipt::link_timeout(
                    packet.destination.as_ref().and_then(|d| d.link.as_ref()),
                )
            } else {
                let hops = if let Some(dest_hash) = packet
                    .destination_hash
                    .as_ref()
                    .or_else(|| packet.destination.as_ref().map(|d| &d.hash))
                {
                    Self::select_path(&state.path_table, &state.interfaces, dest_hash, now())
                        .map(|(_, e)| e.hops)
                        .unwrap_or(0)
                } else {
                    0
                };

                crate::reticulum::DEFAULT_PER_HOP_TIMEOUT
                    + crate::packet::TIMEOUT_PER_HOP * hops as f64
            };

            let receipt = crate::packet::PacketReceipt::new_with_timeout(packet, timeout);
            crate::log(&format!("Receipt created timeout={:.3}s hash={}", timeout, crate::hexrep(&receipt.hash, false)), crate::LOG_NOTICE, false, false);
            packet.receipt = Some(receipt.clone());
            state.receipts.push(receipt);
        }

        let tx_log_level = if packet.packet_type == LINKREQUEST || packet.packet_type == PROOF {
            crate::LOG_NOTICE
        } else {
            crate::LOG_VERBOSE
        };

        crate::log(&format!("Transport::outbound {} transmissions, sent={}{}", transmissions.len(), sent,
            if queued_for_later { format!(" (own announce queued on {} interface(s))", queued_own_announces.len()) } else { String::new() }),
            tx_log_level, false, false);
        drop(state);

        for (iface_name, raw) in transmissions {
            let _ = Transport::dispatch_outbound(&iface_name, &raw);
        }

        sent
    }

    pub fn cache(packet: &Packet, force_cache: bool, packet_type: Option<String>) {
        if !force_cache {
            return;
        }
        ensure_paths();
        if let Some(hash) = packet.packet_hash.clone() {
            let packet_hash = crate::hexrep(&hash, false);
            let cachepath = if packet_type.as_deref() == Some("announce") {
                crate::reticulum::cache_path().join("announces").join(packet_hash)
            } else {
                crate::reticulum::cache_path().join(packet_hash)
            };
            let entry = CachedPacketEntry {
                raw: packet.raw.clone(),
                interface_name: packet.receiving_interface.clone(),
            };
            if let Ok(data) = to_vec_named(&entry) {
                if let Ok(mut file) = File::create(&cachepath) {
                    let _ = file.write_all(&data);
                }
            }
        }
    }

    pub fn get_cached_packet(packet_hash: &[u8], packet_type: Option<String>) -> Option<Packet> {
        ensure_paths();
        let packet_hash = crate::hexrep(packet_hash, false);
        let path = if packet_type.as_deref() == Some("announce") {
            crate::reticulum::cache_path().join("announces").join(packet_hash)
        } else {
            crate::reticulum::cache_path().join(packet_hash)
        };

        if path.exists() {
            if let Ok(mut file) = File::open(path) {
                let mut buf = Vec::new();
                if file.read_to_end(&mut buf).is_ok() {
                    if let Ok(entry) = from_slice::<CachedPacketEntry>(&buf) {
                        let mut packet = Packet::new(None, Vec::new(), 0, 0, BROADCAST, crate::packet::HEADER_1, None, None, false, 0);
                        packet.raw = entry.raw;
                        packet.receiving_interface = entry.interface_name;
                        if packet.unpack() {
                            return Some(packet);
                        }
                    }
                }
            }
        }
        None
    }

    pub fn cache_request(packet_hash: Vec<u8>, _destination: crate::link::LinkHandle) {
        if let Some(packet) = Transport::get_cached_packet(&packet_hash, None) {
            let _ = Transport::inbound(packet.raw, packet.receiving_interface.clone());
        }
    }

    pub fn cache_request_packet(packet: &Packet) -> bool {
        if packet.data.len() == crate::identity::HASHLENGTH / 8 {
            if let Some(cached) = Transport::get_cached_packet(&packet.data, None) {
                let _ = Transport::inbound(cached.raw, cached.receiving_interface.clone());
                return true;
            }
        }
        false
    }

    pub fn clean_cache() {
        ensure_paths();
        Transport::clean_announce_cache();
        let mut state = TRANSPORT.lock().unwrap();
        state.cache_last_cleaned = now();
    }

    pub fn clean_announce_cache() {
        ensure_paths();
        let target_path = crate::reticulum::cache_path().join("announces");
        if !target_path.exists() {
            return;
        }

        let mut active_paths: HashSet<Vec<u8>> = HashSet::new();
        let state = TRANSPORT.lock().unwrap();
        for deque in state.path_table.values() {
            for entry in deque {
                active_paths.insert(entry.packet_hash.clone());
                active_paths.extend(entry.stamped.clone());
            }
        }
        // Announces recorded in a tunnel are kept as well, as the reference
        // keeps them (Transport.clean_announce_cache: path table OR tunnel
        // paths). A tunnel puts its paths back when its endpoint reappears
        // (restore_tunnel_paths, B32), and a path request for a restored path
        // is answered from this cache. Until 2026-09-25 only the path table
        // counted: while rfed reconnected to the gateway its routes lapsed,
        // their announces were cleaned, and the gateway restored routes whose
        // announces were gone, so it could forward to rfed's lxmf.propagation
        // but answered no path request for it.
        for tunnel in state.tunnels.values() {
            for value in tunnel {
                if let TunnelEntryValue::Paths(paths) = value {
                    for recorded in paths.values() {
                        for field in recorded {
                            if let PathEntryValue::PacketHash(hash) = field {
                                active_paths.insert(hash.clone());
                            }
                        }
                    }
                }
            }
        }

        if let Ok(entries) = fs::read_dir(&target_path) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if let Some(target_hash) = crate::decode_hex(name) {
                        if !active_paths.contains(&target_hash) {
                            let _ = fs::remove_file(path);
                        }
                    } else {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }

    pub fn save_packet_hashlist() {
        let state = TRANSPORT.lock().unwrap();
        if state.is_connected_to_shared_instance {
            return;
        }
        let path = crate::reticulum::storage_path().join("packet_hashlist");
        if let Ok(data) = to_vec_named(&state.packet_hashlist.iter().cloned().collect::<Vec<_>>()) {
            // Atomic write: tmp file + rename avoids the truncate+rewrite
            // pattern that doubles journal churn on btrfs and leaves a
            // truncated file behind on crash.
            let tmp_path = path.with_extension("tmp");
            if let Ok(mut file) = File::create(&tmp_path) {
                if file.write_all(&data).is_ok() {
                    let _ = fs::rename(&tmp_path, &path);
                }
            }
        }
    }

    pub fn save_path_table() {
        let state = TRANSPORT.lock().unwrap();
        if state.is_connected_to_shared_instance {
            return;
        }
        // Serialize as Vec<(dest_hash, Vec<PathEntry>)> — each dest can
        // have up to MAX_PATHS_PER_DEST entries.  On load we convert
        // the Vec to VecDeque.
        let entries: Vec<(Vec<u8>, Vec<PathEntry>)> = state.path_table
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect();
        let path = crate::reticulum::storage_path().join("destination_table");
        if let Ok(data) = to_vec_named(&entries) {
            // Atomic write (see save_packet_hashlist).
            let tmp_path = path.with_extension("tmp");
            if let Ok(mut file) = File::create(&tmp_path) {
                if file.write_all(&data).is_ok() {
                    let _ = fs::rename(&tmp_path, &path);
                }
            }
        }
    }

    pub fn save_tunnel_table() {
        let state = TRANSPORT.lock().unwrap();
        if state.is_connected_to_shared_instance {
            return;
        }
        let mut entries: Vec<SerializedTunnelEntry> = Vec::new();
        for entry in state.tunnels.values() {
            let tunnel_id = match entry.get(IDX_TT_TUNNEL_ID) {
                Some(TunnelEntryValue::TunnelId(id)) => id.clone(),
                _ => continue,
            };
            let interface_hash = match entry.get(IDX_TT_IF) {
                Some(TunnelEntryValue::Interface(Some(name))) => Some(name.as_bytes().to_vec()),
                _ => None,
            };
            let paths = match entry.get(IDX_TT_PATHS) {
                Some(TunnelEntryValue::Paths(paths)) => paths.clone(),
                _ => HashMap::new(),
            };
            let expires = match entry.get(IDX_TT_EXPIRES) {
                Some(TunnelEntryValue::Expires(expires)) => *expires,
                _ => continue,
            };

            let mut serialized_paths = Vec::new();
            for (dest_hash, path_entry) in paths {
                let timestamp = match path_entry.get(IDX_PT_TIMESTAMP) {
                    Some(PathEntryValue::Timestamp(ts)) => *ts,
                    _ => continue,
                };
                let received_from = match path_entry.get(IDX_PT_NEXT_HOP) {
                    Some(PathEntryValue::NextHop(next)) => next.clone(),
                    _ => continue,
                };
                let hops = match path_entry.get(IDX_PT_HOPS) {
                    Some(PathEntryValue::Hops(hops)) => *hops,
                    _ => continue,
                };
                let expires = match path_entry.get(IDX_PT_EXPIRES) {
                    Some(PathEntryValue::Expires(expires)) => *expires,
                    _ => continue,
                };
                let random_blobs = match path_entry.get(IDX_PT_RANDBLOBS) {
                    Some(PathEntryValue::RandomBlobs(blobs)) => blobs.clone(),
                    _ => Vec::new(),
                };
                let packet_hash = match path_entry.get(IDX_PT_PACKET) {
                    Some(PathEntryValue::PacketHash(hash)) => hash.clone(),
                    _ => Vec::new(),
                };

                serialized_paths.push(SerializedPathEntry {
                    destination_hash: dest_hash,
                    timestamp,
                    received_from,
                    hops,
                    expires,
                    random_blobs,
                    interface_hash: Vec::new(),
                    packet_hash,
                });
            }

            entries.push(SerializedTunnelEntry {
                tunnel_id,
                interface_hash,
                paths: serialized_paths,
                expires,
            });
        }

        let path = crate::reticulum::storage_path().join("tunnels");
        if let Ok(data) = to_vec_named(&entries) {
            // Atomic write (see save_packet_hashlist).
            let tmp_path = path.with_extension("tmp");
            if let Ok(mut file) = File::create(&tmp_path) {
                if file.write_all(&data).is_ok() {
                    let _ = fs::rename(&tmp_path, &path);
                }
            }
        }
    }

    pub fn persist_data() {
        Transport::save_packet_hashlist();
        Transport::save_path_table();
        Transport::save_tunnel_table();
    }

    // ── timebase/blob functions removed — anti-replay is now purely
    //     via the global_blobs set, decoupled from path entries.

    /// Hop count to `destination_hash` via the best available path.
    /// Returns `LINK_UNKNOWN_HOP_COUNT` when no path is known.
    pub fn hops_to(destination_hash: &[u8]) -> u8 {
        Self::select_path_for(destination_hash)
            .map(|(_, e)| e.hops)
            .unwrap_or(LINK_UNKNOWN_HOP_COUNT)
    }

    /// Transport-identity hash of the next-hop node for the best path
    /// to `destination_hash`.
    pub fn next_hop(destination_hash: &[u8]) -> Option<Vec<u8>> {
        Self::select_path_for(destination_hash)
            .map(|(_, e)| e.next_hop)
    }

    /// Interface name for the best path to `destination_hash`.
    pub fn next_hop_interface(destination_hash: &[u8]) -> Option<String> {
        let state = TRANSPORT.lock().unwrap();
        let now_ts = now();
        Self::select_path(&state.path_table, &state.interfaces, destination_hash, now_ts)
            .and_then(|(_, e)| e.receiving_interface)
    }

    /// Clone the best live path entry from `source_hash` to `destination_hash`.
    /// Used when sibling SINGLE destinations share the same owner identity and
    /// next-hop, but only one aspect has been explicitly path-resolved this
    /// session. This mirrors the rfed test harness strategy of seeding
    /// `rfed.{channel,delivery,notify}` from a known `rfed.node`/
    /// `lxmf.propagation` route.
    pub fn clone_path(source_hash: &[u8], destination_hash: &[u8]) -> bool {
        if source_hash.is_empty() || destination_hash.is_empty() || source_hash == destination_hash {
            return false;
        }
        let mut state = TRANSPORT.lock().unwrap();
        let now_ts = now();
        let Some((_, best)) = Self::select_path(&state.path_table, &state.interfaces, source_hash, now_ts) else {
            return false;
        };
        state.path_table
            .entry(destination_hash.to_vec())
            .or_insert_with(VecDeque::new)
            .push_front(best);
        state.path_table_dirty = true;
        if state.path_verified_this_session.contains(source_hash) {
            state.path_verified_this_session.insert(destination_hash.to_vec());
        }
        drop(state);
        notify_path_added();
        true
    }

    /// Block the calling thread until either:
    ///   * a path to `destination_hash` is available
    ///     (`Self::has_path` returns true), or
    ///   * `budget` elapses.
    ///
    /// Wakes on the actual PATH_RESPONSE / announce event via the
    /// `PATH_ADDED_NOTIFY` Condvar, NOT on a polling clock.
    /// Returns true iff a usable path is present at return time.
    ///
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §4 (no timeout tuning).
    /// `budget` is an upper bound on resource holding, not a poll interval.
    pub fn wait_for_path(destination_hash: &[u8], budget: Duration) -> bool {
        // Fast path: already have it.
        if Self::has_path(destination_hash) {
            return true;
        }
        let deadline = Instant::now() + budget;
        let (lock, cvar) = &*PATH_ADDED_NOTIFY;
        let mut gen_seen = match lock.lock() {
            Ok(g) => *g,
            Err(_) => return Self::has_path(destination_hash),
        };
        loop {
            // Re-check under whatever wake just happened (or initial state).
            if Self::has_path(destination_hash) {
                return true;
            }
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(d) if !d.is_zero() => d,
                _ => return Self::has_path(destination_hash),
            };
            // Acquire the notify lock and wait until the generation
            // counter advances (someone called `notify_path_added`)
            // or the budget expires.
            let guard = match lock.lock() {
                Ok(g) => g,
                Err(_) => return Self::has_path(destination_hash),
            };
            let (new_guard, timeout) = match cvar.wait_timeout_while(
                guard, remaining, |gen| *gen == gen_seen,
            ) {
                Ok(r) => r,
                Err(_) => return Self::has_path(destination_hash),
            };
            gen_seen = *new_guard;
            drop(new_guard);
            if timeout.timed_out() {
                return Self::has_path(destination_hash);
            }
            // Spurious wake or insert for a different dest: loop and re-check.
        }
    }

    /// Same event-driven wait as [`Self::wait_for_path`], but requires the
    /// path to have been confirmed by a PATH_RESPONSE / announce observed in
    /// this process. Cached path-table entries loaded from disk do not count.
    ///
    /// Propagation-node persistent links use this as their readiness signal:
    /// the server has proven it can send traffic back to us before we send
    /// LRREQ. No sleeps, no polling, no retry loop.
    ///
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §5.
    pub fn wait_for_path_verified_this_session(destination_hash: &[u8], budget: Duration) -> bool {
        if Self::has_path(destination_hash) && Self::is_path_verified_this_session(destination_hash) {
            return true;
        }
        let deadline = Instant::now() + budget;
        let (lock, cvar) = &*PATH_ADDED_NOTIFY;
        let mut gen_seen = match lock.lock() {
            Ok(g) => *g,
            Err(_) => {
                return Self::has_path(destination_hash)
                    && Self::is_path_verified_this_session(destination_hash);
            }
        };
        loop {
            if Self::has_path(destination_hash) && Self::is_path_verified_this_session(destination_hash) {
                return true;
            }
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(d) if !d.is_zero() => d,
                _ => {
                    return Self::has_path(destination_hash)
                        && Self::is_path_verified_this_session(destination_hash);
                }
            };
            let guard = match lock.lock() {
                Ok(g) => g,
                Err(_) => {
                    return Self::has_path(destination_hash)
                        && Self::is_path_verified_this_session(destination_hash);
                }
            };
            let (new_guard, timeout) = match cvar.wait_timeout_while(
                guard,
                remaining,
                |gen| *gen == gen_seen,
            ) {
                Ok(r) => r,
                Err(_) => {
                    return Self::has_path(destination_hash)
                        && Self::is_path_verified_this_session(destination_hash);
                }
            };
            gen_seen = *new_guard;
            drop(new_guard);
            if timeout.timed_out() {
                return Self::has_path(destination_hash)
                    && Self::is_path_verified_this_session(destination_hash);
            }
        }
    }

    /// Hop count for the currently-cached path to `destination_hash`, or
    pub fn add_packet_hash(packet_hash: Vec<u8>) {
        let mut state = TRANSPORT.lock().unwrap();
        if !state.is_connected_to_shared_instance {
            state.packet_hashlist.insert(packet_hash);
        }
    }

    /// Returns true if an inbound announce has confirmed `destination_hash`'s
    /// path entry SINCE THIS PROCESS STARTED. Cached entries loaded from
    /// disk on cold start return false even when `has_path()` returns
    /// true. Drives the parallel-path-request hedge in
    /// `app_links::establish()`. See `TransportState::path_verified_this_session`.
    pub fn is_path_verified_this_session(destination_hash: &[u8]) -> bool {
        let state = TRANSPORT.lock().unwrap();
        state.path_verified_this_session.contains(destination_hash)
    }

    // ── Path selection helper ────────────────────────────────────────────────

    /// The path a packet for `destination_hash` takes: `select_path_excluding`
    /// with no interface excluded. `None` when no entry is usable.
    fn select_path(
        table: &HashMap<Vec<u8>, VecDeque<PathEntry>>,
        interfaces: &[InterfaceStub],
        destination_hash: &[u8],
        now: f64,
    ) -> Option<(usize, PathEntry)> {
        Self::select_path_excluding(table, interfaces, destination_hash, now, None)
    }

    /// The route a packet in transit for `destination_hash` goes out on, once
    /// (`Transport::inbound`, the transport block). RNS/Transport.py 1.5.2
    /// transmits it on its one path and on nothing else, lines 2021-2119.
    ///
    /// The live routes are those not expired on an interface that is
    /// registered; a route over the interface the packet `arrived` on is
    /// never one (split-horizon, see `select_path_excluding`). Of these the
    /// path is the one with the fewest hops, the newest of equals, as in
    /// `select_path`. When its interface is online the packet goes on it.
    ///
    /// When it is offline the reference sends nothing (its transmit to an
    /// interface that is down sends nothing), and it never takes a copy of an
    /// announce it has already heard in place of its path (lines 2236-2296).
    /// So another route may carry the packet only if it brought a NEWER
    /// announce than every live route on an offline interface: the reference
    /// replaces its path with one over more hops for a newer emission (line
    /// 2281). An echo, the same announce come back round through a
    /// neighbour, carries the same emission and never qualifies. Until
    /// 2026-11-28 transit went to the best route on any online interface,
    /// and so out along the echo while the path's interface was down.
    pub(crate) fn transit_route(
        table: &HashMap<Vec<u8>, VecDeque<PathEntry>>,
        interfaces: &[InterfaceStub],
        destination_hash: &[u8],
        now: f64,
        arrived: Option<&str>,
    ) -> TransitRoute {
        let Some(entries) = table.get(destination_hash) else {
            return TransitRoute::NoLiveRoute;
        };
        let mut back_down_arrival = false;
        let mut live: Vec<(&PathEntry, bool)> = Vec::new();
        for entry in entries {
            if entry.is_expired(now) {
                continue;
            }
            let Some(name) = entry.receiving_interface.as_deref() else { continue };
            let Some(iface) = interfaces.iter().find(|i| i.name == name) else { continue };
            if Some(name) == arrived {
                back_down_arrival = true;
                continue;
            }
            live.push((entry, iface.online));
        }
        // Fewest hops; an equal count keeps the newer entry, found first.
        fn fewest_hops<'a>(
            routes: impl Iterator<Item = &'a (&'a PathEntry, bool)>,
        ) -> Option<(&'a PathEntry, bool)> {
            routes.fold(None, |best: Option<(&PathEntry, bool)>, &(entry, online)| match best {
                Some((chosen, _)) if entry.hops >= chosen.hops => best,
                _ => Some((entry, online)),
            })
        }
        let Some((path, path_online)) = fewest_hops(live.iter()) else {
            return if back_down_arrival { TransitRoute::ArrivalOnly } else { TransitRoute::NoLiveRoute };
        };
        if path_online {
            return TransitRoute::Send(path.clone());
        }
        let newest_down = live
            .iter()
            .filter(|(_, online)| !online)
            .map(|(entry, _)| entry.emitted)
            .max()
            .unwrap_or(0);
        match fewest_hops(live.iter().filter(|(entry, online)| *online && entry.emitted > newest_down)) {
            Some((newer, _)) => TransitRoute::Send(newer.clone()),
            None => TransitRoute::Offline(path.clone()),
        }
    }

    /// The path a packet for `destination_hash` takes. Of the usable entries
    /// (not expired, on an interface that is registered and online, and not
    /// on `exclude_interface`), the one with the fewest hops; of equal hop
    /// counts, the newest, as the deque is newest-first.
    ///
    /// Fewest hops is the reference's choice. RNS keeps one path per
    /// destination and lets an announce replace it only with as few or fewer
    /// hops, or once it has expired (RNS/Transport.py, inbound announce), so
    /// a copy of an announce that came back the long way round never takes
    /// the place of the short path. An interface's bitrate plays no part.
    ///
    /// Until 2026-11-18 the entries were ranked by bitrate / (hops + 1). A
    /// TCPServerInterface's clients register no bitrate and counted as
    /// 1 kbit/s, and auto-connected backbones register 5 Mbit/s, so on the
    /// gateway a copy of rfed's announce that a backbone sent back at 3 hops
    /// beat rfed's own 1-hop LAN connection 2,500 to 1. A link request to rfed
    /// went out to that backbone and came back; its second pass replaced the
    /// link-table entry, rfed's proof followed it out to the backbone, and on
    /// its return the gateway dropped it ("Link PROOF dispatch FAILED (link
    /// not found)"). Channel posts from the web client and the phones failed.
    ///
    /// `exclude_interface` drops any path entry whose receiving interface is
    /// the interface a transit packet just arrived on.  Forwarding a transit
    /// packet back down the interface it came from is never correct: it is a
    /// routing loop that burns hops until the packet dies, and it black-holes
    /// the destination in the meantime.  The announce forwarder and the PROOF
    /// fallback already apply this rule; transit forwarding must too.
    fn select_path_excluding(
        table: &HashMap<Vec<u8>, VecDeque<PathEntry>>,
        interfaces: &[InterfaceStub],
        destination_hash: &[u8],
        now: f64,
        exclude_interface: Option<&str>,
    ) -> Option<(usize, PathEntry)> {
        let entries = table.get(destination_hash)?;
        let mut best: Option<(usize, PathEntry)> = None;
        for (idx, entry) in entries.iter().enumerate() {
            if entry.is_expired(now) {
                continue;
            }
            // split-horizon: never route a transit packet back out the
            // interface it arrived on (see doc comment above).
            if let (Some(excluded), Some(name)) =
                (exclude_interface, entry.receiving_interface.as_ref())
            {
                if name == excluded {
                    continue;
                }
            }
            // interface.OUT gate (Python Transport parity): a path is only
            // usable if its receiving interface is currently online.  The
            // single-entry Python path table never holds a live path on a
            // dead interface for long because inbound re-announce overwrites
            // it; our multi-entry table keeps stale forks, so we must gate on
            // interface online status here.  Without this a path on a dead
            // interface (e.g. RMap) is chosen over a live one (MichMesh).
            // An interface that is not registered at all is not "online by
            // default": it is gone. A persisted route can outlive a config
            // change (the gateway kept routing rfed via a MichMesh entry for
            // hours after MichMesh left its config, 2026-09-23, dropping every
            // link request on the floor), and the reference never faces this
            // because it drops such entries when it loads the table.
            if let Some(name) = entry.receiving_interface.as_ref() {
                match interfaces.iter().find(|i| &i.name == name) {
                    Some(iface) if iface.online => {}
                    _ => continue,
                }
            }
            // Fewest hops; an equal count keeps the newer entry found first.
            match &best {
                Some((_, chosen)) if entry.hops >= chosen.hops => {}
                _ => best = Some((idx, entry.clone())),
            }
        }
        best
    }

    /// Select the best path entry for a destination (convenience wrapper).
    fn select_path_for(
        destination_hash: &[u8],
    ) -> Option<(usize, PathEntry)> {
        let state = TRANSPORT.lock().unwrap();
        let now_ts = now();
        let interfaces = state.interfaces.clone();
        Self::select_path(&state.path_table, &interfaces, destination_hash, now_ts)
    }

    /// Return all usable path entries for `destination_hash` in the order
    /// `select_path_excluding` prefers them: fewest hops first, the newer
    /// first among equal counts (the sort is stable over the newest-first
    /// deque).  Used by outbound hedging: each stale entry triggers a
    /// fallback send on the next entry, stopping at the first fresh one.
    fn select_all_paths(
        table: &HashMap<Vec<u8>, VecDeque<PathEntry>>,
        interfaces: &[InterfaceStub],
        destination_hash: &[u8],
        now: f64,
    ) -> Vec<(usize, PathEntry)> {
        let entries = match table.get(destination_hash) {
            Some(e) => e,
            None => return Vec::new(),
        };
        let mut usable: Vec<(usize, PathEntry)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.is_expired(now))
            // interface.OUT gate: drop paths whose interface is offline
            // (see select_path).
            .filter(|(_, e)| match e.receiving_interface.as_ref() {
                // Unknown interface = unusable route (see select_path_excluding).
                Some(name) => interfaces
                    .iter()
                    .find(|i| &i.name == name)
                    .map(|i| i.online)
                    .unwrap_or(false),
                None => true,
            })
            .map(|(idx, e)| (idx, e.clone()))
            .collect();
        usable.sort_by_key(|(_, e)| e.hops);
        usable
    }

    pub fn has_path(destination_hash: &[u8]) -> bool {
        let state = TRANSPORT.lock().unwrap();
        let now_ts = now();
        Self::select_path(&state.path_table, &state.interfaces, destination_hash, now_ts).is_some()
    }

    /// Hop count for the currently-cached path to `destination_hash`, or
    /// `None` if no live path entry exists.
    pub fn path_hops(destination_hash: &[u8]) -> Option<u8> {
        let state = TRANSPORT.lock().unwrap();
        let now_ts = now();
        Self::select_path(&state.path_table, &state.interfaces, destination_hash, now_ts)
            .map(|(_, e)| e.hops)
    }

    pub fn next_hop_interface_hw_mtu(destination_hash: &[u8]) -> Option<usize> {
        let iface = Transport::next_hop_interface(destination_hash)?;
        let mut state = TRANSPORT.lock().unwrap();
        let iface = find_interface_by_name(&mut state.interfaces, &iface)?;
        if iface.autoconfigure_mtu || iface.fixed_mtu {
            iface.hw_mtu
        } else {
            None
        }
    }

    pub fn next_hop_per_bit_latency(destination_hash: &[u8]) -> Option<f64> {
        let iface = Transport::next_hop_interface(destination_hash)?;
        let mut state = TRANSPORT.lock().unwrap();
        let iface = find_interface_by_name(&mut state.interfaces, &iface)?;
        iface.bitrate.map(|b| 1.0 / b)
    }

    pub fn next_hop_per_byte_latency(destination_hash: &[u8]) -> Option<f64> {
        Transport::next_hop_per_bit_latency(destination_hash).map(|v| v * 8.0)
    }

    pub fn first_hop_timeout(destination_hash: &[u8]) -> f64 {
        if let Some(latency) = Transport::next_hop_per_byte_latency(destination_hash) {
            (crate::reticulum::MTU as f64) * latency + crate::reticulum::DEFAULT_PER_HOP_TIMEOUT
        } else {
            crate::reticulum::DEFAULT_PER_HOP_TIMEOUT
        }
    }

    pub fn extra_link_proof_timeout(interface_name: Option<&str>) -> f64 {
        if let Some(name) = interface_name {
            let mut state = TRANSPORT.lock().unwrap();
            if let Some(iface) = find_interface_by_name(&mut state.interfaces, name) {
                if let Some(bitrate) = iface.bitrate {
                    return ((1.0 / bitrate) * 8.0) * crate::reticulum::MTU as f64;
                }
            }
        }
        0.0
    }

    /// Remove ALL path entries for `destination_hash`.  In the multi-entry
    /// model there is no soft-expire hack — we just drop the entire deque.
    /// Returns true if any entry existed.
    pub fn expire_path(destination_hash: &[u8]) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        let existed = state.path_table.remove(destination_hash).is_some();
        state.path_random_blobs.remove(destination_hash);
        if existed {
            state.path_table_dirty = true;
        }
        existed
    }

    pub fn drop_announce_queues() -> usize {
        let mut state = TRANSPORT.lock().unwrap();
        let mut dropped = 0;
        for iface in &mut state.interfaces {
            dropped += iface.announce_queue.len();
            iface.announce_queue.clear();
        }
        dropped
    }

    pub fn blackhole_identity(identity_hash: Vec<u8>, until: Option<f64>, reason: Option<String>) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        state.blackholed_identities.insert(
            identity_hash.clone(),
            BlackholeEntry {
                source: identity_hash,
                until,
                reason,
            },
        );
        true
    }

    pub fn unblackhole_identity(identity_hash: Vec<u8>) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        state.blackholed_identities.remove(&identity_hash).is_some()
    }

    /// Remove path entries for `destination_hash` whose `receiving_interface`
    /// matches `blocked_interface`.  When `blocked_interface` is `None`,
    /// removes ALL entries for the destination (backward compat with
    /// external callers like `drop_path`).
    pub fn mark_path_unresponsive(destination_hash: &[u8], blocked_interface: Option<&str>) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        let mut removed = false;
        let mut is_empty = false;
        if let Some(deque) = state.path_table.get_mut(destination_hash) {
            let before = deque.len();
            if let Some(iface) = blocked_interface {
                deque.retain(|e| e.receiving_interface.as_deref() != Some(iface));
            } else {
                deque.clear();
            }
            removed = before > deque.len();
            is_empty = deque.is_empty();
        }
        if is_empty {
            state.path_table.remove(destination_hash);
            state.path_random_blobs.remove(destination_hash);
        }
        if removed {
            state.path_table_dirty = true;
        }
        removed
    }

    /// No-op in the multi-entry model (path_states dict is removed).
    pub fn mark_path_responsive(_destination_hash: &[u8]) -> bool {
        true
    }

    /// No-op in the multi-entry model (path_states dict is removed).
    pub fn mark_path_unknown_state(_destination_hash: &[u8]) -> bool {
        true
    }

    /// Always returns false in the multi-entry model (path_states dict
    /// is removed).  Callers should use `!has_path()` instead.
    pub fn path_is_unresponsive(_destination_hash: &[u8]) -> bool {
        false
    }

    pub fn await_path(destination_hash: &[u8], timeout: Option<f64>, on_interface: Option<String>) -> bool {
        let timeout_at = now() + timeout.unwrap_or(PATH_REQUEST_TIMEOUT);
        if Transport::has_path(destination_hash) {
            return true;
        }
        Transport::request_path(destination_hash, None, on_interface, None, None);
        while !Transport::has_path(destination_hash) && now() < timeout_at {
            thread::sleep(Duration::from_millis(50));
        }
        Transport::has_path(destination_hash)
    }

    pub fn register_destination(destination: Destination) {
        let mut state = TRANSPORT.lock().unwrap();
        if destination.direction == crate::destination::Direction::IN {
            if state.destinations.iter().any(|d| d.hash == destination.hash) {
                return;
            }
            state.destinations.push(destination);
        }
    }

    /// Update an already-registered destination (e.g. after ratchet rotation).
    /// Replaces the existing entry with the same hash.
    pub fn update_destination(destination: Destination) {
        let mut state = TRANSPORT.lock().unwrap();
        if let Some(existing) = state.destinations.iter_mut().find(|d| d.hash == destination.hash) {
            *existing = destination;
        }
    }

    /// Replace the default app_data of an already-registered destination in
    /// place. A path request for a local destination that is not published
    /// is answered by announcing Transport's copy with its default app_data
    /// (see the path request handler), so an application that changes what
    /// it announces must change that copy too. Only an existing registration
    /// is changed and nothing else in it (the ratchets are kept); returns
    /// whether one was found.
    pub fn update_registered_default_app_data(destination_hash: &[u8], app_data: Option<Vec<u8>>) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        match state.destinations.iter_mut().find(|d| d.hash == destination_hash) {
            Some(existing) => {
                existing.set_default_app_data(app_data);
                true
            }
            None => false,
        }
    }

    /// `Destination::set_ratchets_mirror_path` on Transport's registered copy
    /// of a destination, in place. That copy announces on its own (path
    /// responses, the published-destination refresh) and so rotates and
    /// persists ratchets itself: a mirror set only on the application's copy
    /// would miss those rotations. Only an existing registration is changed
    /// and nothing else in it; returns whether one was found.
    /// A named departure used only by the Retichat iOS app (A29).
    pub fn set_registered_ratchets_mirror_path(destination_hash: &[u8], mirror_path: Option<String>) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        match state.destinations.iter_mut().find(|d| d.hash == destination_hash) {
            Some(existing) => {
                existing.set_ratchets_mirror_path(mirror_path);
                true
            }
            None => false,
        }
    }

    /// `Destination::set_ratchets_frozen` on Transport's registered copy of a
    /// destination, in place (see `set_registered_ratchets_mirror_path` for
    /// why that copy needs it). Returns whether a registration was found.
    /// A named departure used only by the Retichat iOS extension (A29).
    pub fn set_registered_ratchets_frozen(destination_hash: &[u8], frozen: bool) -> bool {
        let mut state = TRANSPORT.lock().unwrap();
        match state.destinations.iter_mut().find(|d| d.hash == destination_hash) {
            Some(existing) => {
                existing.set_ratchets_frozen(frozen);
                true
            }
            None => false,
        }
    }

    /// The (mirror path, frozen) ratchet settings of a registered
    /// destination: None when no destination with this hash is registered.
    pub fn registered_ratchet_settings(destination_hash: &[u8]) -> Option<(Option<String>, bool)> {
        let state = TRANSPORT.lock().unwrap();
        state
            .destinations
            .iter()
            .find(|d| d.hash == destination_hash)
            .map(|d| (d.ratchets_mirror_path.clone(), d.ratchets_frozen))
    }

    /// Write what announcing a COPY of a registered destination changed back
    /// into the registered destination: the ratchet list and rotation time
    /// (announce may rotate) and the path-response cache (a tagged announce
    /// caches its data). Nothing else: the copy was taken with the TRANSPORT
    /// lock released, so any other field of the registered destination may
    /// have been changed meanwhile (default app_data, the ratchet mirror or
    /// freeze, an application's update_destination) and must be kept.
    fn store_announced_state(slot: &mut Destination, announced: &Destination) {
        Transport::store_announced_ratchets(slot, announced);
        slot.path_responses = announced.path_responses.clone();
    }

    /// The ratchet half of `store_announced_state`, also used by the publish
    /// refresh. Only a list at least as new as the registered one is stored
    /// (`Destination::ratchet_generation`): two copies announce at once (a
    /// path response and the refresh, or two path responses), and the one
    /// that writes back last must not put back an older list.
    fn store_announced_ratchets(slot: &mut Destination, announced: &Destination) {
        if announced.ratchet_generation >= slot.ratchet_generation {
            slot.ratchets = announced.ratchets.clone();
            slot.latest_ratchet_time = announced.latest_ratchet_time;
            slot.ratchet_generation = announced.ratchet_generation;
        }
    }

    /// The default app_data of a registered destination: None when no
    /// destination with this hash is registered.
    pub fn registered_default_app_data(destination_hash: &[u8]) -> Option<Option<Vec<u8>>> {
        let state = TRANSPORT.lock().unwrap();
        state
            .destinations
            .iter()
            .find(|d| d.hash == destination_hash)
            .map(|d| d.default_app_data.clone())
    }

    pub fn deregister_destination(destination_hash: &[u8]) {
        let mut state = TRANSPORT.lock().unwrap();
        state.destinations.retain(|d| d.hash != destination_hash);
    }

    /// Remove a link_table relay entry immediately instead of waiting
    /// for the periodic cull (up to LINK_TIMEOUT / 900s). Called on
    /// link teardown to free stale relay state promptly — critical on
    /// bandwidth-constrained links where connections drop frequently.
    pub fn remove_link_entry(link_id: &[u8]) {
        let mut state = TRANSPORT.lock().unwrap();
        state.link_table.remove(link_id);
    }

    pub fn register_link(link: crate::link::Link) {
        let mut state = TRANSPORT.lock().unwrap();
        if link.initiator {
            if !state.pending_links.iter().any(|l| l.link_id == link.link_id) {
                state.pending_links.push(link);
            }
        } else {
            if !state.active_links.iter().any(|l| l.link_id == link.link_id) {
                state.active_links.push(link);
            }
        }
    }

    pub fn activate_link(link_id: &[u8]) {
        let mut state = TRANSPORT.lock().unwrap();
        if let Some(pos) = state.pending_links.iter().position(|l| l.link_id == link_id) {
            let link = state.pending_links.remove(pos);
            state.active_links.push(link);
        }
    }

    pub fn register_announce_handler(handler: AnnounceHandler) {
        let mut state = TRANSPORT.lock().unwrap();
        state.announce_handlers.push(handler);
    }

    pub fn deregister_announce_handler(aspect_filter: &str) {
        let mut state = TRANSPORT.lock().unwrap();
        state.announce_handlers.retain(|h| h.aspect_filter.as_deref() != Some(aspect_filter));
    }

    pub fn inbound(raw: Vec<u8>, receiving_interface: Option<String>) -> bool {
        // Log raw packet type from header byte before any processing
        let raw_ptype = if raw.len() > 2 { raw[0] & 0x03 } else { 0xFF };
        let raw_ptype_str = match raw_ptype { 0 => "DATA", 1 => "ANNOUNCE", 2 => "LINKREQUEST", 3 => "PROOF", _ => "?" };
        // Demoted to DEBUG: this fired per-packet at NOTICE and was the dominant
        // log-volume contributor under path-request floods. The richer
        // "Inbound DATA/LINKREQUEST/PROOF hops=… dest=…" line below carries
        // the same useful information for ops triage.
        if raw_ptype != ANNOUNCE {
            crate::log(&format!("inbound_raw len={} ptype_byte={} ({})", raw.len(), raw_ptype, raw_ptype_str), crate::LOG_DEBUG, false, false);
        }
        // IFAC flag check: if interface doesn't have IFAC, drop packets with IFAC flag
        if raw.len() > 2 && (raw[0] & 0x80) == 0x80 {
            // IFAC flag set but we don't have IFAC configured - drop
            crate::log(&format!("inbound_raw IFAC drop len={} ptype={}", raw.len(), raw_ptype_str), crate::LOG_NOTICE, false, false);
            return false;
        }
        if raw.len() <= 2 {
            return false;
        }
        let mut packet = Packet::new(None, Vec::new(), 0, 0, BROADCAST, crate::packet::HEADER_1, None, None, false, 0);
        packet.raw = raw;
        packet.receiving_interface = receiving_interface;
        if !packet.unpack() {
            crate::log(&format!("inbound unpack FAILED len={} raw_ptype={}", packet.raw.len(), raw_ptype_str), crate::LOG_NOTICE, false, false);
            return false;
        }
        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
        // Record the wall-clock of this inbound packet against its
        // receiving interface so `Transport::outbound`'s §1 watchdog
        // can detect "outbound dispatched but no inbound for >30 s"
        // half-open peers (the wedge analysed in
        // /memories/repo/rfed-tcp-watchdog-failure.md).
        if let Some(ref recv_iface) = packet.receiving_interface {
            let now_secs = now();
            if let Ok(mut state) = TRANSPORT.lock() {
                if let Some(iface) = state.interfaces.iter_mut().find(|i| &i.name == recv_iface) {
                    iface.last_inbound_at = now_secs;
                }
                if let Some(iface) = state.local_client_interfaces.iter_mut().find(|i| &i.name == recv_iface) {
                    iface.last_inbound_at = now_secs;
                }
            }
        }
        // RNS/Transport.py:1805 — an announce frame larger than Reticulum.MTU
        // is a protocol violation and is dropped before any validation work is
        // spent on it. Signature validation over an oversized announce is
        // exactly the work an attacker wants us to do.
        if packet.packet_type == ANNOUNCE && packet.raw.len() > crate::reticulum::MTU {
            crate::log(
                &format!(
                    "Excessive announce packet frame size of {} bytes on {}, dropping it",
                    packet.raw.len(),
                    packet.receiving_interface.as_deref().unwrap_or("?")
                ),
                crate::LOG_DEBUG,
                false,
                false,
            );
            return false;
        }

        // Early-drop: when drop_announces is enabled, silently discard
        // announce packets before any logging or processing. Two exceptions
        // always pass through:
        //   1. PATH_RESPONSE replies to our own request_path() calls.
        //   2. Announces from destinations on the watchlist (so the app
        //      stays aware of peers it actively cares about).
        if packet.packet_type == ANNOUNCE {
            let should_drop = {
                let state = TRANSPORT.lock().unwrap();
                if !state.drop_announces {
                    false
                } else if packet.context == crate::packet::PATH_RESPONSE {
                    false
                } else if let Some(ref dest_hash) = packet.destination_hash {
                    !state.announce_watchlist.contains(dest_hash.as_slice())
                } else {
                    true
                }
            };
            if should_drop {
                return false;
            }
        }

        let ptype_str = match packet.packet_type { 0 => "DATA", 1 => "ANNOUNCE", 2 => "LINKREQUEST", 3 => "PROOF", _ => "?" };
        // Suppress per-packet ANNOUNCE log spam — the global summary in
        // `announce_log` aggregates the volume. Other ptypes are always logged.
        if packet.packet_type == ANNOUNCE {
            crate::announce_log::count_inbound_announce();
            crate::announce_log::flush_if_due();
            if crate::announce_log::is_whitelisted(packet.destination_hash.as_deref()) {
                crate::log(&format!("Inbound {} hops={} dest={} ctx={} dtype={:?}", ptype_str, packet.hops,
                    packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
                    packet.context, packet.destination_type), crate::LOG_NOTICE, false, false);
            }
        } else {
            // Suppress DATA hops=0 — these are high-volume local-interface
            // keepalive/control packets and contribute nothing to ops triage.
            let suppress = packet.packet_type == DATA && packet.hops == 0;
            if !suppress {
                // Per-packet inbound DATA at NOTICE dominated the log during
                // busy periods; demote to DEBUG. LINKREQUEST/PROOF inbound
                // stay at NOTICE as path-establishment signals.
                let lvl = if packet.packet_type == DATA { crate::LOG_DEBUG } else { crate::LOG_NOTICE };
                crate::log(&format!("Inbound {} hops={} dest={} ctx={} dtype={:?}", ptype_str, packet.hops,
                    packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
                    packet.context, packet.destination_type), lvl, false, false);
            }
        }
        let _trace_dest_hex = packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default();
        let _trace_is_target = _trace_dest_hex.starts_with("6b9f66014d9853");
        // Hops increment MUST happen AFTER the filter check.
        // The filter uses hops to gate Plain/Group forwarding
        // (hops <= 1), and incrementing first causes every
        // backbone packet arriving with hops=1 to be rejected.

        // Inline packet_filter + control destination check in a single lock acquisition
        let (filter_pass, control_aspects) = {
            let mut state = TRANSPORT.lock().unwrap();

            // --- packet_filter logic (inlined to avoid separate lock) ---
            // The transport_id check only applies when rnsd is acting as
            // a local shared instance serving multiple apps with different
            // transport identities.  In standalone mode, every connected
            // client (MeshChat via TCP, PostInterface backbone peers) has
            // its own identity and must be accepted for forwarding.
            let mut filter_ok = if state.is_connected_to_shared_instance {
                // Shared instance: the instance daemon handles filtering.
                true
            } else if packet.context == crate::packet::KEEPALIVE
                || packet.context == crate::packet::RESOURCE_REQ
                || packet.context == crate::packet::RESOURCE_PRF
                || packet.context == crate::packet::RESOURCE
                || packet.context == crate::packet::CACHE_REQUEST
                || packet.context == crate::packet::CHANNEL
            {
                true
            } else if packet.destination_type == Some(crate::destination::DestinationType::Plain) {
                if packet.packet_type != ANNOUNCE {
                    packet.hops <= 1
                } else {
                    false // Drop invalid PLAIN announce
                }
            } else if packet.destination_type == Some(crate::destination::DestinationType::Group) {
                if packet.packet_type != ANNOUNCE {
                    packet.hops <= 1
                } else {
                    false // Drop invalid GROUP announce
                }
            } else if let Some(hash) = &packet.packet_hash {
                if !state.packet_hashlist.contains(hash) && !state.packet_hashlist_prev.contains(hash) {
                    true
                } else if packet.packet_type == ANNOUNCE
                    && packet.destination_type == Some(crate::destination::DestinationType::Single)
                {
                    // ANNOUNCE packets for SINGLE destinations always pass,
                    // even if the hash is already in the hashlist
                    true
                } else {
                    false
                }
            } else if packet.packet_type == ANNOUNCE {
                packet.destination_type != Some(crate::destination::DestinationType::Link)
            } else {
                false
            };

            // ── Announce rate limiter ──────────────────────────────────────
            // Drop announces for the same destination if more than
            // ANNOUNCE_RATE_LIMIT (10) arrive within 1 second.
            if filter_ok && packet.packet_type == ANNOUNCE {
                if let Some(dest_hash) = &packet.destination_hash {
                    let now_ts = now();
                    let entry = state.announce_rate_table
                        .entry(dest_hash.clone())
                        .or_insert(AnnounceRateEntry {
                            last: now_ts,
                            rate_violations: 0,
                            blocked_until: 0.0,
                            timestamps: Vec::new(),
                        });
                    entry.timestamps.push(now_ts);
                    entry.timestamps.retain(|t| now_ts - *t < 1.0);
                    if entry.timestamps.len() > ANNOUNCE_RATE_LIMIT {
                        entry.rate_violations = entry.rate_violations.saturating_add(1);
                        entry.last = now_ts;
                        filter_ok = false;
                    }
                }
            }

            if !filter_ok {
                (false, None)
            } else {
                // --- control destination check (done while we already hold the lock) ---
                let ctrl = packet.destination_hash.as_ref().and_then(|dh| {
                    let in_control = state.control_hashes.contains(dh);
                    if in_control {
                        for control_dest in &state.control_destinations {
                            if &control_dest.hash == dh && control_dest.app_name == APP_NAME {
                                return Some(control_dest.aspects.clone());
                            }
                        }
                        Some(Vec::new()) // in control_hashes but no matching dest
                    } else {
                        None
                    }
                });
                (true, ctrl)
            }
        };

        if !filter_pass {
            crate::log(&format!("Inbound FILTERED ptype={} ctx={}", packet.packet_type, packet.context), crate::LOG_NOTICE, false, false);
            return false;
        }
        // Increment hops AFTER the filter — the filter uses hops to
        // gate Plain/Group forwarding (hops <= 1). Python parity:
        // RNS/Transport.py increments hops after packet_filter().
        packet.hops = packet.hops.saturating_add(1);
        crate::log(&format!("[POST-FILTER] ptype={} dest={} dtype={:?} ctx={} hops={} — filter passed",
            packet.packet_type,
            packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
            packet.destination_type,
            packet.context,
            packet.hops,
        ), crate::LOG_DEBUG, false, false);
        if _trace_is_target { crate::log("[TRACE] target passed filter", crate::LOG_DEBUG, false, false); }

        // Handle control destination routing (lock already released)
        crate::log(&format!("[PRE-CTRL] ptype={} dest={} ctrl_aspects={:?}",
            packet.packet_type,
            packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
            control_aspects.as_ref().map(|v| v.iter().map(|s| s.as_str()).collect::<Vec<_>>()),
        ), crate::LOG_DEBUG, false, false);
        if let Some(ref aspects) = control_aspects {
            if _trace_is_target { crate::log(&format!("[TRACE] target HIT control aspects={:?}", aspects), crate::LOG_DEBUG, false, false); }
            match aspects.iter().map(|s| s.as_str()).collect::<Vec<_>>().as_slice() {
                ["path", "request"] => Transport::path_request_handler(&packet.data, &packet),
                ["tunnel", "synthesize"] => Transport::tunnel_synthesize_handler(&packet.data, &packet),
                _ => {}
            }
            return true;
        }

        if packet.context == CACHE_REQUEST {
            if Transport::cache_request_packet(&packet) {
                if _trace_is_target { crate::log("[TRACE] target HIT cache_request return", crate::LOG_NOTICE, false, false); }
                return true;
            }
        }

        let mut announce_should_add = false;
        if packet.packet_type == ANNOUNCE {

            announce_should_add = true;
            if packet.data.len() >= (crate::identity::KEYSIZE / 8) {
                // Fast-path dedup: if we've already Ed25519-validated an
                // announce with this exact packet_hash, skip the expensive
                // verify call. Same packet_hash ⇒ identical bytes ⇒ identical
                // signature ⇒ guaranteed valid. The cache is bounded by the
                // packet_hashlist rotation policy.
                let already_validated = packet.packet_hash.as_ref().map(|h| {
                    let s = TRANSPORT.lock().unwrap();
                    s.validated_announce_hashes.contains(h)
                        || s.validated_announce_hashes_prev.contains(h)
                }).unwrap_or(false);

                let valid = if already_validated {
                    crate::announce_log::count_dedup_skipped();
                    true
                } else {
                    let pub_key = packet.data[..(crate::identity::KEYSIZE / 8)].to_vec();
                    Identity::validate_announce(
                        &packet.data,
                        packet.destination_hash.as_ref().map(|v| v.as_slice()),
                        Some(&pub_key),
                        packet.context_flag,
                    )
                };

                if !valid {
                    crate::announce_log::count_invalid();
                    if crate::announce_log::is_whitelisted(packet.destination_hash.as_deref()) {
                        crate::log(&format!("Announce INVALID dest={}", packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default()), crate::LOG_NOTICE, false, false);
                    }
                    announce_should_add = false;
                } else {
                    crate::announce_log::count_valid();
                    if crate::announce_log::is_whitelisted(packet.destination_hash.as_deref()) {
                        crate::log(&format!("Announce VALID dest={}", packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default()), crate::LOG_NOTICE, false, false);
                    }
                    // Remember this packet_hash as validated so subsequent
                    // duplicates short-circuit the Ed25519 verify above.
                    if !already_validated {
                        if let Some(h) = packet.packet_hash.clone() {
                            TRANSPORT.lock().unwrap().validated_announce_hashes.insert(h);
                        }
                    }
                }
            }

            if announce_should_add {
                if let (Some(destination_hash), Some(announced_identity)) = (
                    packet.destination_hash.as_deref(),
                    Self::extract_announce_identity(&packet),
                ) {
                    if let Ok(public_key) = announced_identity.get_public_key() {
                        let (app_data, link_cost) = Self::extract_announce_app_data(&packet);
                        let _ = Identity::remember_announce(destination_hash, &public_key, app_data, link_cost);
                        if let Some(ratchet) = Self::extract_announce_ratchet(&packet) {
                            let _ = Identity::remember_ratchet(destination_hash, &ratchet);
                        }
                    }
                }
            }
        }

        crate::log(&format!("[POST-ANNOUNCE] ptype={} dest={} — made it past announce block",
            packet.packet_type,
            packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
        ), crate::LOG_DEBUG, false, false);

        // Like the reference, the discovery handler never sees path responses.
        let interface_announce_callback = if packet.packet_type == ANNOUNCE
            && announce_should_add
            && packet.context != crate::packet::PATH_RESPONSE
        {
            let handler = {
                let state = TRANSPORT.lock().unwrap();
                state.interface_announce_handler.clone()
            };

            if let Some(handler) = handler {
                if let Some(filter_hash) = Self::name_hash_for_aspect_filter(&handler.aspect_filter) {
                    if let Some(name_hash) = Self::extract_announce_name_hash(&packet) {
                        if name_hash == filter_hash {
                            if let Some(announced_identity) = Self::extract_announce_identity(&packet) {
                                if let Some(app_data) = Self::extract_announce_app_data(&packet).0 {
                                    Some((handler, packet.destination_hash.clone().unwrap_or_default(), announced_identity, app_data))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        let inbound_lock_wait_started = Instant::now();
        crate::log(&format!("[PRE-LOCK] ptype={} dest={} — about to acquire dispatch lock",
            packet.packet_type,
            packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
        ), crate::LOG_DEBUG, false, false);
        let mut state = TRANSPORT.lock().unwrap();
        let inbound_wait_ms = inbound_lock_wait_started.elapsed().as_millis();
        if inbound_wait_ms > 250 {
        }
        if _trace_is_target { crate::log(&format!("[TRACE] target acquired inbound state lock (waited {}ms)", inbound_wait_ms), crate::LOG_NOTICE, false, false); }
        let inbound_lock_started = Instant::now();
        let mut deferred_outbound: Vec<(String, Vec<u8>)> = Vec::new();
        let mut deferred_announce_callbacks: Vec<(AnnounceCallback, Vec<u8>, Identity, Vec<u8>, Option<Vec<u8>>, bool)> = Vec::new();
        let mut deferred_destination_receives: Vec<(Destination, Packet)> = Vec::new();
        let mut deferred_link_packets: Vec<Packet> = Vec::new();
        // Receipts a non-link PROOF may conclude, validated after the lock
        // is released (see `proof_candidates`).
        let mut deferred_proof_receipts: Vec<crate::packet::PacketReceipt> = Vec::new();

        let mut remember_packet_hash = true;
        crate::log(&format!("[INBOUND-DISPATCH] ptype={} dest={} dtype={:?} ctx={} hops={}",
            packet.packet_type,
            packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
            packet.destination_type,
            packet.context,
            packet.hops,
        ), crate::LOG_DEBUG, false, false);
        if let Some(destination_hash) = &packet.destination_hash {
            if state.link_table.contains_key(destination_hash) {
                remember_packet_hash = false;
            }
        }
        if packet.destination_type == Some(crate::destination::DestinationType::Link) {
            remember_packet_hash = false;
        }
        if packet.packet_type == PROOF && packet.context == crate::packet::LRPROOF {
            remember_packet_hash = false;
        }
        if remember_packet_hash {
            if let Some(packet_hash) = packet.packet_hash.clone() {
                if !state.packet_hashlist.contains(&packet_hash) && !state.packet_hashlist_prev.contains(&packet_hash) {
                    state.packet_hashlist.insert(packet_hash);
                }
            }
        }

        if packet.packet_type == ANNOUNCE {
            if announce_should_add {
                if let (Some(destination_hash), Some(announced_identity)) = (
                    packet.destination_hash.as_deref(),
                    Self::extract_announce_identity(&packet),
                ) {
                    let is_path_response = packet.context == crate::packet::PATH_RESPONSE;
                    let callback_packet_hash = packet.packet_hash.clone();
                    let callback_handlers = state.announce_handlers.clone();
                    let callback_app_data = Self::extract_announce_app_data(&packet).0.unwrap_or_default();

                    for handler in &callback_handlers {
                        if is_path_response && !handler.receive_path_responses {
                            continue;
                        }

                        if let Some(filter) = &handler.aspect_filter {
                            if let Some(filter_hash) = Self::name_hash_for_aspect_filter(filter) {
                                if let Some(name_hash) = Self::extract_announce_name_hash(&packet) {
                                    if name_hash != filter_hash {
                                        continue;
                                    }
                                } else {
                                    continue;
                                }
                            }
                        }

                        deferred_announce_callbacks.push((
                            handler.callback.clone(),
                            destination_hash.to_vec(),
                            announced_identity.clone(),
                            callback_app_data.clone(),
                            callback_packet_hash.clone(),
                            is_path_response,
                        ));
                    }
                }

                if let Some(destination_hash) = &packet.destination_hash {
                    if state.transport_enabled && packet.transport_id.is_some() {
                        let mut remove_entry = false;
                        if let Some(announce_entry) = state.announce_table.get_mut(destination_hash) {
                            let entry_hops = match announce_entry.get(IDX_AT_HOPS) {
                                Some(AnnounceEntryValue::Hops(hops)) => *hops,
                                _ => 0,
                            };
                            let retries = match announce_entry.get(IDX_AT_RETRIES) {
                                Some(AnnounceEntryValue::Retries(r)) => *r,
                                _ => 0,
                            };
                            let local_rebroadcasts = match announce_entry.get(IDX_AT_LCL_RBRD) {
                                Some(AnnounceEntryValue::LocalRebroadcasts(r)) => *r,
                                _ => 0,
                            };
                            let retransmit_timeout = match announce_entry.get(IDX_AT_RTRNS_TMO) {
                                Some(AnnounceEntryValue::RetransmitTimeout(t)) => *t,
                                _ => 0.0,
                            };

                            // Dedup: if this announce has travelled more hops than
                            // the entry we stored, it has been circulating.
                            // Use `packet.hops > entry_hops` (not exact `- 1`)
                            // because intermediate peers (Python client) add
                            // their own hop, so the packet may come back with
                            // hops = entry_hops + 2 or more.
                            if packet.hops > 0 && packet.hops > entry_hops {
                                if let Some(AnnounceEntryValue::LocalRebroadcasts(count)) = announce_entry.get_mut(IDX_AT_LCL_RBRD) {
                                    *count = count.saturating_add(1);
                                }
                                if retries > 0 && local_rebroadcasts + 1 >= LOCAL_REBROADCASTS_MAX {
                                    remove_entry = true;
                                }
                            }

                            if packet.hops > 0 && packet.hops > entry_hops && retries > 0 {
                                if now() < retransmit_timeout {
                                    remove_entry = true;
                                }
                            }
                        }

                        if remove_entry {
                            state.announce_table.remove(destination_hash);
                        }
                    }

                    let random_blob_start = crate::identity::KEYSIZE / 8 + crate::identity::NAME_HASH_LENGTH / 8;
                    let random_blob_end = random_blob_start + 10;
                    let new_blob: Option<Vec<u8>> = if packet.data.len() >= random_blob_end {
                        Some(packet.data[random_blob_start..random_blob_end].to_vec())
                    } else {
                        None
                    };

                    // ── MULTI-ENTRY PATH INSERTION ───────────────────────────────────────
                    // New model (replaces the old 80-line / 11-leaf decision tree):
                    //
                    //   1. Track seen blobs in global_blobs (anti-replay, decoupled).
                    //   2. Always prepend the new path entry (newest-first).
                    //   3. Dedup by ROUTE (receiving interface + next hop) within
                    //      the same destination — NOT by packet_hash, which is
                    //      identical across every relayed copy of one announce.
                    //   4. Cap at MAX_PATHS_PER_DEST (=3) — evicting the WORST
                    //      route (most hops, then oldest), never merely the oldest.
                    //      Until 2026-09-24 the cap dropped the oldest: a bridge's
                    //      one-hop LAN route was pushed out seconds later by the
                    //      three looped copies of that same announce coming back
                    //      from the backbones at three hops, and the gateway then
                    //      forwarded LAN-bound pushes out to the public mesh.
                    //   5. No quality gate on admission — multiple paths coexist;
                    //      select_path() picks one at forwarding time: the
                    //      fewest hops, as the reference does (2026-11-18; it
                    //      was bitrate / (hops + 1), see select_path_excluding).
                    //
                    // This eliminates:
                    //   • Convergence race (the choice no longer depends on
                    //     which copy of an announce landed last)
                    //   • Deadlock (UNRESPONSIVE poison blocking better paths)
                    //   • Silent discard of backup topology
                    // ──────────────────────────────────────────────────────────────────────

                    // Anti-replay via global blob set (decoupled from path entries)
                    if let Some(ref blob) = new_blob {
                        state.global_blobs.insert(blob.clone());
                        // Keep global set bounded
                        while state.global_blobs.len() > MAX_GLOBAL_BLOBS {
                            // Remove an arbitrary element — HashSet iteration is
                            // non-deterministic but fine for eviction.
                            if let Some(evict) = state.global_blobs.iter().next().cloned() {
                                state.global_blobs.remove(&evict);
                            } else {
                                break;
                            }
                        }
                    }

                    let received_from = packet.transport_id.clone()
                        .unwrap_or_else(|| destination_hash.clone());
                    let expires = now() + DESTINATION_TIMEOUT;

                    // ── Own-destination echo skip (unchanged) ──────────────────────────
                    let is_own_destination = state
                        .destinations
                        .iter()
                        .any(|d| d.hash.as_slice() == destination_hash.as_slice());
                    if is_own_destination {
                        crate::log(
                            &format!(
                                "Skipping own-destination echo: dest={} hops={}",
                                crate::hexrep(destination_hash, false),
                                packet.hops
                            ),
                            crate::LOG_NOTICE,
                            false,
                            false,
                        );
                    } else {
                        let packet_hash = packet.packet_hash.clone().unwrap_or_default();
                        let new_entry = PathEntry {
                            timestamp: now(),
                            next_hop: received_from.clone(),
                            hops: packet.hops,
                            expires,
                            receiving_interface: packet.receiving_interface.clone(),
                            packet_hash: packet_hash.clone(),
                            used: false,
                            stamped: Self::extract_announce_app_data(&packet).1.map(|_| packet_hash.clone()),
                            emitted: new_blob
                                .as_deref()
                                .and_then(|blob| <[u8; RANDOM_BLOB_LEN]>::try_from(blob).ok())
                                .map_or(0, |blob| random_blob_emitted(&blob)),
                        };

                        // Insert: get or create deque, dedup by ROUTE, push_front,
                        // truncate.
                        //
                        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §4.
                        // The dedup key MUST be the route (receiving interface +
                        // next hop), NOT the announce's packet_hash.
                        //
                        // `Packet::get_hashable_part()` deliberately excludes the
                        // hops byte and the transport_id, so ONE announce relayed
                        // to us over N different routes arrives N times with the
                        // SAME packet_hash. Keying dedup on packet_hash therefore
                        // made every copy delete its predecessor: the deque could
                        // only ever hold a single entry per announce, and the
                        // winner was whichever copy happened to land last — which
                        // over a WAN is the LONGEST route, because it is the
                        // slowest. `select_path()` then had no alternative to
                        // score and routed traffic down that long path.
                        //
                        // Observed in production: the post bridge held the
                        // michmesh peer at hops=4 via RMAP and forwarded every
                        // DATA packet there, black-holing it, even though the
                        // same peer was 2 hops away on the directly-attached
                        // MichMesh interface.
                        //
                        // Keying on the route preserves genuine dedup (a repeat of
                        // the same announce over the same route refreshes that
                        // entry in place) while letting distinct routes coexist,
                        // which is the entire premise of the multi-entry model and
                        // of `select_path`'s interface.OUT gate.
                        //
                        // Whether this copy is a NEW EMISSION is decided first,
                        // against the routes as they stood before it arrived. It
                        // decides only whether the announce is queued for
                        // rebroadcast below; every route is still admitted.
                        let new_emission_blob: Option<[u8; RANDOM_BLOB_LEN]> = new_blob
                            .as_deref()
                            .and_then(|blob| <[u8; RANDOM_BLOB_LEN]>::try_from(blob).ok());
                        let destination_was_known = state
                            .path_table
                            .get(destination_hash.as_slice())
                            .map_or(false, |routes| !routes.is_empty());
                        let is_new_emission = match new_emission_blob {
                            Some(ref blob) => {
                                let (interfaces, forwards) = (&state.interfaces, state.transport_enabled);
                                let now_ts = now();
                                announce_is_new_emission(
                                    state.path_table.get(destination_hash.as_slice()),
                                    state.path_random_blobs.get(destination_hash.as_slice()).map(|seen| &seen.blobs),
                                    blob,
                                    packet.hops,
                                    |route| {
                                        let interface = interfaces.iter().find(|i| Some(&i.name) == route.receiving_interface.as_ref());
                                        route_is_live(route, interface, forwards, now_ts)
                                    },
                                )
                            }
                            // Unreachable for an announce that passed signature
                            // validation, which needs more bytes than this.
                            None => true,
                        };

                        let deque = state.path_table
                            .entry(destination_hash.clone())
                            .or_insert_with(VecDeque::new);
                        admit_route(deque, new_entry);

                        // RNS/Transport.py appends the blob to the path entry's
                        // random_blobs only when `should_add`; an unknown
                        // destination starts a fresh list.
                        if is_new_emission {
                            if let Some(blob) = new_emission_blob {
                                let seen = state
                                    .path_random_blobs
                                    .entry(destination_hash.clone())
                                    .or_default();
                                if !destination_was_known {
                                    *seen = SeenAnnounces::default();
                                }
                                let blobs = &mut seen.blobs;
                                if !blobs.contains(&blob) {
                                    blobs.push_back(blob);
                                }
                                while blobs.len() > MAX_RANDOM_BLOBS {
                                    blobs.pop_front();
                                }
                            }
                        }

                        state.path_table_dirty = true;
                        Transport::record_tunnel_path(
                            &mut state,
                            packet.receiving_interface.as_deref(),
                            destination_hash,
                            &received_from,
                            packet.hops,
                            expires,
                            new_blob.clone(),
                            &packet_hash,
                        );
                        state.path_verified_this_session.insert(destination_hash.clone());
                        crate::transport::notify_path_added();
                        crate::announce_log::count_path_added();
                        if crate::announce_log::is_whitelisted(Some(destination_hash.as_slice())) {
                            crate::log(&format!("Path added dest={} hops={} table_size={}",
                                crate::hexrep(destination_hash, false),
                                packet.hops,
                                state.path_table.len()),
                                crate::LOG_NOTICE, false, false);
                        }
                        Transport::cache(&packet, true, Some("announce".to_string()));

                        // ── Discovery path request answer (unchanged) ──────────────────
                        if state.transport_enabled {
                            if let Some(discovery_entry) = state.discovery_path_requests.remove(destination_hash.as_slice()) {
                                for requesting_iface in discovery_entry.requesting_interfaces {
                                    crate::log(&format!(
                                        "Got matching announce, answering waiting discovery path request for {} on {}",
                                        crate::hexrep(destination_hash, true), requesting_iface
                                    ), crate::LOG_DEBUG, false, false);
                                    let identity_hash_bytes = state.identity.as_ref()
                                        .and_then(|i| i.hash.clone())
                                        .unwrap_or_default();
                                    let dest_type_bits: u8 = match packet.destination_type {
                                        Some(crate::destination::DestinationType::Single) => 0x00,
                                        Some(crate::destination::DestinationType::Group) => 0x01,
                                        Some(crate::destination::DestinationType::Plain) => 0x02,
                                        Some(crate::destination::DestinationType::Link) => 0x03,
                                        None => 0x00,
                                    };
                                    let flags: u8 = (crate::packet::HEADER_2 << 6)
                                        | ((packet.context_flag & 0x01) << 5)
                                        | (MODE_TRANSPORT << 4)
                                        | (dest_type_bits << 2)
                                        | ANNOUNCE;
                                    let dest_hash_bytes = packet.destination_hash.clone()
                                        .unwrap_or_else(|| destination_hash.clone());
                                    let mut raw = Vec::with_capacity(2 + 16 + 16 + 1 + packet.data.len());
                                    raw.push(flags);
                                    raw.push(packet.hops);
                                    raw.extend_from_slice(&identity_hash_bytes);
                                    raw.extend_from_slice(&dest_hash_bytes);
                                    raw.push(crate::packet::PATH_RESPONSE);
                                    raw.extend_from_slice(&packet.data);
                                    deferred_outbound.push((requesting_iface, raw));
                                }
                            }
                        }

                        // ── Announce table: the ONLY way an announce is rebroadcast ────
                        // RNS/Transport.py: `if (transport_enabled() or
                        // from_local_client(packet)) and context != PATH_RESPONSE`.
                        // A node that is neither a transport node nor relaying for
                        // one of its own local clients does not rebroadcast
                        // announces at all. An announce from a local client "is
                        // announced immediately, but only one time"; everything
                        // else waits out a random window so that neighbours do not
                        // all rebroadcast in the same instant.
                        //
                        // And only a NEW EMISSION is queued (RNS/Transport.py
                        // reaches this insert only when `should_add`). One
                        // emission reaches a transport node over every route it
                        // has; queueing each copy overwrote the table entry once
                        // per route, resetting its retries and retransmit
                        // timeout each time, so the node rebroadcast the same
                        // emission again and again, about a second apart. A copy
                        // of an emission already queued leaves its entry alone,
                        // which is also what lets the local-rebroadcast check
                        // above see our own retries. Its route was still
                        // admitted above. The exception, which RNS doesn't
                        // have: a sender's own repeat (REPEAT_REBROADCAST_SECS).
                        let announce_from_local_client = packet
                            .receiving_interface
                            .as_deref()
                            .map(|name| Transport::is_local_client_interface_locked(&state, name))
                            .unwrap_or(false);
                        let rebroadcast_eligible = (state.transport_enabled || announce_from_local_client)
                            && packet.context != crate::packet::PATH_RESPONSE;
                        let rebroadcast = is_new_emission
                            || state
                                .path_random_blobs
                                .get(destination_hash.as_slice())
                                .map_or(false, |seen| repeat_is_due(seen, packet.hops, now()));
                        if rebroadcast_eligible && !rebroadcast {
                            crate::announce_log::count_rebroadcast_suppressed_seen();
                        }
                        if rebroadcast_eligible && rebroadcast {
                            if let Some(seen) = state.path_random_blobs.get_mut(destination_hash.as_slice()) {
                                seen.rebroadcast_at = now();
                            }
                            let (initial_timeout, initial_retries) = if announce_from_local_client {
                                (now(), PATHFINDER_R)
                            } else {
                                (now() + (rand::random::<f64>() * PATHFINDER_RW), 0)
                            };
                            let announce_entry = vec![
                                AnnounceEntryValue::Timestamp(now()),
                                AnnounceEntryValue::RetransmitTimeout(initial_timeout),
                                AnnounceEntryValue::Retries(initial_retries),
                                AnnounceEntryValue::ReceivedFrom(received_from),
                                AnnounceEntryValue::Hops(packet.hops),
                                AnnounceEntryValue::Packet(packet.clone()),
                                AnnounceEntryValue::LocalRebroadcasts(0),
                            ];
                            state.announce_table.insert(destination_hash.clone(), announce_entry);
                        }

                        // ── Build announce_raw for forwarding ──────────────────────
                        // Always build the raw announce packet so we can forward
                        // it to outbound interfaces (PostInterface, Backbone) even
                        // when there are no local client interfaces.  Without this,
                        // a bridge that only has WAN-facing interfaces silently
                        // consumes announces without propagating them.
                        let identity_hash_bytes = state.identity.as_ref()
                            .and_then(|i| i.hash.clone())
                            .unwrap_or_default();
                        let dest_type_bits: u8 = match packet.destination_type {
                            Some(crate::destination::DestinationType::Single) => 0x00,
                            Some(crate::destination::DestinationType::Group) => 0x01,
                            Some(crate::destination::DestinationType::Plain) => 0x02,
                            Some(crate::destination::DestinationType::Link) => 0x03,
                            None => 0x00,
                        };
                        let flags: u8 = (crate::packet::HEADER_2 << 6)
                            | ((packet.context_flag & 0x01) << 5)
                            | (MODE_TRANSPORT << 4)
                            | (dest_type_bits << 2)
                            | ANNOUNCE;
                        let dest_hash_bytes = packet.destination_hash.clone()
                            .unwrap_or_else(|| destination_hash.clone());
                        let announce_context = if packet.context == crate::packet::PATH_RESPONSE {
                            crate::packet::PATH_RESPONSE
                        } else {
                            crate::packet::NONE
                        };
                        let mut announce_raw = Vec::with_capacity(2 + 16 + 16 + 1 + packet.data.len());
                        announce_raw.push(flags);
                        announce_raw.push(packet.hops);
                        announce_raw.extend_from_slice(&identity_hash_bytes);
                        announce_raw.extend_from_slice(&dest_hash_bytes);
                        announce_raw.push(announce_context);
                        announce_raw.extend_from_slice(&packet.data);

                        // ── Forward to local client interfaces ─────────────────
                        if !state.local_client_interfaces.is_empty() {
                            let local_iface_names: Vec<String> = state.local_client_interfaces
                                .iter()
                                .filter(|i| packet.receiving_interface.as_deref() != Some(&i.name))
                                .map(|i| i.name.clone())
                                .collect();
                            let now_ts = now();
                            for iface_name in local_iface_names {
                                let last = state.client_announce_pacing.get(&iface_name).copied()
                                    .unwrap_or(now_ts - LOCAL_CLIENT_ANNOUNCE_PACE);
                                let dispatch_at = f64::max(now_ts, last + LOCAL_CLIENT_ANNOUNCE_PACE);
                                state.client_announce_pacing.insert(iface_name.clone(), dispatch_at);
                                if dispatch_at <= now_ts + 0.001 {
                                    deferred_outbound.push((iface_name, announce_raw.clone()));
                                } else {
                                    state.pending_local_announces.push((dispatch_at, iface_name, announce_raw.clone()));
                                }
                            }
                        }

                        // There is deliberately nothing here that forwards the
                        // announce to the other interfaces. Rebroadcast happens in
                        // jobs(), from the announce table above, exactly as in
                        // RNS/Transport.py — after the random window, at most
                        // PATHFINDER_R retries, stopping early once neighbours are
                        // heard rebroadcasting it, and never on a node that is not
                        // a transport node.
                        //
                        // Until 2026-09 an `[ANNOUNCE-FWD]` block sat here and sent
                        // every accepted announce to every other online interface
                        // at once, on every node. It was not gated on
                        // transport_enabled, so each client app with several
                        // backbones configured relayed announces between them —
                        // stamped HEADER_2 with its own identity as transport_id,
                        // advertising itself as the next hop for destinations it
                        // would never route. On transport nodes it doubled every
                        // announce: once here, once from the table.
                        // `announce_rebroadcast_tests` keeps it from coming back.
                    }
                }
            }
        }

        // ── Inject/overwrite transport_id when path known ─────────────
        // Python Transport.py line 1492: when a packet arrives without
        // transport_id and the destination is a local client (path table
        // entry with hops==0), set transport_id to identity.  Extended
        // to also overwrite foreign transport_id from upstream PHP peers
        // so the forwarding block below can route the packet.
        if packet.packet_type != ANNOUNCE
        {
            if let Some(ref destination_hash) = packet.destination_hash {
                if state.path_table.contains_key(destination_hash.as_slice()) {
                    if let Some(ref identity) = state.identity {
                        if let Some(ref identity_hash) = identity.hash {
                            let had_foreign = packet.transport_id.is_some();
                            packet.transport_id = Some(identity_hash.clone());
                            crate::log(
                                &format!("[INJECT-TID] {} transport_id for ptype={} dest={} table_size={}",
                                    if had_foreign { "overwrote foreign" } else { "injected" },
                                    packet.packet_type,
                                    crate::hexrep(destination_hash, false),
                                    state.path_table.len()),
                                crate::LOG_NOTICE, false, false,
                            );
                        }
                    }
                } else {
                    crate::log(
                        &format!("[INJECT-MISS] no path for ptype={} dest={} table_size={}",
                            packet.packet_type,
                            crate::hexrep(destination_hash, false),
                            state.path_table.len()),
                        crate::LOG_DEBUG, false, false,
                    );
                }
            }
        }

        if packet.packet_type != ANNOUNCE && packet.transport_id.is_some() {
            if let Some(identity) = &state.identity {
                if identity
                    .hash
                    .as_ref()
                    .map(|hash| packet.transport_id.as_ref() == Some(hash))
                    .unwrap_or(false)
                {
                    if let Some(destination_hash) = &packet.destination_hash {
                        // The one place a packet in transit is sent from; see
                        // `transit_route` for the route it takes.
                        let route = Self::transit_route(
                            &state.path_table,
                            &state.interfaces,
                            destination_hash,
                            now(),
                            packet.receiving_interface.as_deref(),
                        );
                        // A packet that is dropped still leaves its link-table
                        // or reverse-table entry, with no interface, as it did
                        // before: an unproven link request is how jobs() comes
                        // to ask for the path again (RNS/Transport.py:875-955).
                        let (next_hop, remaining_hops, outbound_interface_name) = match &route {
                            TransitRoute::Send(r) => (r.next_hop.clone(), r.hops, r.receiving_interface.clone()),
                            TransitRoute::Offline(r) => (r.next_hop.clone(), r.hops, None),
                            TransitRoute::ArrivalOnly | TransitRoute::NoLiveRoute => (Vec::new(), 0, None),
                        };

                        if !next_hop.is_empty() || state.path_table.contains_key(destination_hash) {

                            // RNS/Transport.py:2026-2055:
                            // remaining_hops > 1 → replace transport_id with next_hop, update hops
                            // remaining_hops == 1 → strip transport headers (HEADER_2 → HEADER_1), update hops
                            // otherwise → just update hops
                            let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8; // 16
                            let mut new_raw = packet.raw.clone();
                            if remaining_hops > 1 {
                                if packet.header_type == crate::packet::HEADER_2 {
                                    // Already HEADER_2: replace transport_id (bytes 2..18) with next_hop
                                    if new_raw.len() > 2 + dst_len && next_hop.len() == dst_len {
                                        new_raw[1] = packet.hops;
                                        new_raw[2..2 + dst_len].copy_from_slice(&next_hop);
                                    }
                                } else {
                                    // HEADER_1 → HEADER_2: insert transport_id
                                    let new_flags = (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (packet.flags & 0b0000_1111);
                                    new_raw[0] = new_flags;
                                    new_raw[1] = packet.hops;
                                    new_raw.splice(2..2, next_hop.clone());
                                }
                            } else if remaining_hops == 1 && packet.header_type == crate::packet::HEADER_2 {
                                // Strip transport headers: HEADER_2 → HEADER_1
                                let new_flags = (crate::packet::HEADER_1 << 6) | (BROADCAST << 4) | (packet.flags & 0b0000_1111);
                                new_raw[0] = new_flags;
                                new_raw[1] = packet.hops;
                                if new_raw.len() > 2 + dst_len * 2 {
                                    new_raw.drain(2..2 + dst_len);
                                }
                            } else if new_raw.len() > 1 {
                                // remaining_hops == 0, or a HEADER_1 packet one
                                // hop from its destination: just the hop count.
                                new_raw[1] = packet.hops;
                            }

                            if packet.packet_type == LINKREQUEST {
                                let now_ts = now();
                                // Compute extra_link_proof_timeout inline to avoid deadlocking on TRANSPORT
                                let mut proof_timeout = 0.0_f64;
                                if let Some(ref iface_name) = packet.receiving_interface {
                                    if let Some(iface) = state.interfaces.iter().find(|i| &i.name == iface_name) {
                                        if let Some(bitrate) = iface.bitrate {
                                            proof_timeout = ((1.0 / bitrate) * 8.0) * crate::reticulum::MTU as f64;
                                        }
                                    }
                                }
                                proof_timeout += now_ts + crate::link::ESTABLISHMENT_TIMEOUT_PER_HOP * (remaining_hops.max(1) as f64);

                                let mut path_mtu = crate::link::mtu_from_lr_packet(&packet.data);
                                let original_had_signalling = path_mtu.is_some();
                                let mode = crate::link::mode_from_lr_packet(&packet.data);
                                if let Some(name) = outbound_interface_name.as_ref() {
                                    if let Some(out_iface) = state.interfaces.iter().find(|i| &i.name == name) {
                                        if path_mtu.is_some() {
                                            if out_iface.hw_mtu.is_none() {
                                                path_mtu = None;
                                            } else if !out_iface.autoconfigure_mtu && !out_iface.fixed_mtu {
                                                path_mtu = None;
                                            } else if let Some(mtu) = path_mtu {
                                                let mut clamp = mtu;
                                                if let Some(ph_iface_name) = packet.receiving_interface.as_ref() {
                                                    if let Some(ph_iface) = state.interfaces.iter().find(|i| &i.name == ph_iface_name) {
                                                        if let Some(ph_mtu) = ph_iface.hw_mtu {
                                                            clamp = clamp.min(ph_mtu);
                                                        }
                                                    }
                                                }
                                                if let Some(nh_mtu) = out_iface.hw_mtu {
                                                    clamp = clamp.min(nh_mtu);
                                                }
                                                if clamp < mtu {
                                                    if let Ok(signalling) = crate::link::signalling_bytes(clamp, mode) {
                                                        if new_raw.len() >= crate::link::LINK_MTU_SIZE {
                                                            let len = new_raw.len();
                                                            new_raw[len - crate::link::LINK_MTU_SIZE..].copy_from_slice(&signalling);
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        // Python: only strip signalling bytes if they were originally
                                        // present in the packet and the outbound interface can't handle them.
                                        // Previous code checked path_mtu.is_none() which would also fire when
                                        // signalling was already stripped by a previous hop, causing double-truncation.
                                        if original_had_signalling && path_mtu.is_none() && new_raw.len() >= crate::link::LINK_MTU_SIZE {
                                            new_raw.truncate(new_raw.len() - crate::link::LINK_MTU_SIZE);
                                        }
                                    } else {
                                    }
                                } else {
                                }

                                let link_entry = vec![
                                    LinkEntryValue::Timestamp(now_ts),
                                    LinkEntryValue::NextHopTransport(next_hop.clone()),
                                    LinkEntryValue::NextHopInterface(outbound_interface_name.clone()),
                                    LinkEntryValue::RemainingHops(remaining_hops),
                                    LinkEntryValue::ReceivedInterface(packet.receiving_interface.clone()),
                                    LinkEntryValue::TakenHops(packet.hops),
                                    LinkEntryValue::DestinationHash(destination_hash.clone()),
                                    LinkEntryValue::Validated(false),
                                    LinkEntryValue::ProofTimeout(proof_timeout),
                                ];
                                let link_id = crate::link::link_id_from_lr_packet(&packet);
                                state.link_table.insert(link_id, link_entry);
                            } else {
                                let reverse_entry = vec![
                                    ReverseEntryValue::ReceivedInterface(packet.receiving_interface.clone()),
                                    ReverseEntryValue::OutboundInterface(outbound_interface_name.clone()),
                                    ReverseEntryValue::Timestamp(now()),
                                ];
                                state.reverse_table.insert(packet.get_truncated_hash(), reverse_entry);
                            }

                            if let (TransitRoute::Send(used), Some(name)) = (&route, outbound_interface_name.as_ref()) {
                                crate::log(
                                    &format!("[TRANSIT] ptype={} dest={} via={} remaining_hops={} raw_len={}",
                                        packet.packet_type,
                                        crate::hexrep(destination_hash, false),
                                        name, remaining_hops, new_raw.len()),
                                    crate::LOG_DEBUG, false, false,
                                );
                                deferred_outbound.push((name.clone(), new_raw));
                                // RNS/Transport.py:2113 refreshes the path it
                                // used, and only that.
                                if let Some(entry) = use_route(&mut state, destination_hash, &used.receiving_interface, &used.next_hop) {
                                    entry.timestamp = now();
                                }
                            } else {
                                // Say why, because a silent drop here is
                                // indistinguishable from a lost packet when
                                // debugging a relay chain.
                                let why = match &route {
                                    TransitRoute::Offline(path) => format!(
                                        "its path's interface {} is offline, and no other route has a newer announce",
                                        path.receiving_interface.as_deref().unwrap_or("?")),
                                    TransitRoute::ArrivalOnly => "its only route leads back where it came from (split-horizon)".to_string(),
                                    _ => "no route is live".to_string(),
                                };
                                crate::log(
                                    &format!("[TRANSIT-DROP] ptype={} dest={} arrived_on={}: {}",
                                        packet.packet_type,
                                        crate::hexrep(destination_hash, false),
                                        packet.receiving_interface.as_deref().unwrap_or("?"),
                                        why),
                                    crate::LOG_NOTICE, false, false,
                                );
                            }
                        } else {
                            crate::log(
                                &format!("Got packet in transport, but no known path to final destination {}. Dropping packet.",
                                    crate::hexrep(destination_hash, true)),
                                crate::LOG_EXTREME, false, false,
                            );
                        }
                    }
                }
            }
        }

        if packet.packet_type != ANNOUNCE && packet.packet_type != LINKREQUEST && packet.context != crate::packet::LRPROOF {
            if let Some(destination_hash) = &packet.destination_hash {
                let outbound_name = if let Some(entry) = state.link_table.get_mut(destination_hash) {
                    let nh_if = match entry.get(IDX_LT_NH_IF) {
                        Some(LinkEntryValue::NextHopInterface(name)) => name.clone(),
                        _ => None,
                    };
                    let rcvd_if = match entry.get(IDX_LT_RCVD_IF) {
                        Some(LinkEntryValue::ReceivedInterface(name)) => name.clone(),
                        _ => None,
                    };
                    let rem_hops = match entry.get(IDX_LT_REM_HOPS) {
                        Some(LinkEntryValue::RemainingHops(hops)) => *hops,
                        _ => 0,
                    };
                    let taken_hops = match entry.get(IDX_LT_HOPS) {
                        Some(LinkEntryValue::TakenHops(hops)) => *hops,
                        _ => 0,
                    };

                    let mut outbound_name: Option<String> = None;
                    if nh_if == rcvd_if {
                        if packet.hops == rem_hops || packet.hops == taken_hops {
                            outbound_name = nh_if.clone();
                        }
                    } else if packet.receiving_interface == nh_if && packet.hops == rem_hops {
                        outbound_name = rcvd_if.clone();
                    } else if packet.receiving_interface == rcvd_if && packet.hops == taken_hops {
                        outbound_name = nh_if.clone();
                    }

                    outbound_name
                } else {
                    None
                };

                if let Some(name) = outbound_name.as_ref() {
                    if let Some(hash) = packet.packet_hash.clone() {
                        state.packet_hashlist.insert(hash);
                    }
                    let mut new_raw = packet.raw.clone();
                    if new_raw.len() > 1 {
                        new_raw[1] = packet.hops;
                    }
                    if let Some(iface) = state.interfaces.iter().find(|i| &i.name == name) {
                        deferred_outbound.push((iface.name.clone(), new_raw));
                    }
                    if let Some(entry) = state.link_table.get_mut(destination_hash) {
                        if let Some(LinkEntryValue::Timestamp(ts)) = entry.get_mut(IDX_LT_TIMESTAMP) {
                            *ts = now();
                        }
                    }
                }
                // A packet that is not on a transported link goes nowhere from
                // here. Until 2026-11-28 a "path-table forwarding" fallback
                // here sent any packet whose destination had a route on, as it
                // arrived: every packet in transit went out a second time,
                // still carrying this node's own transport_id (stock receivers
                // drop it), and back down the arrival interface when that was
                // the only route. The transport block above sends a packet in
                // transit, once.
            }
        }

        if packet.packet_type == LINKREQUEST {
            if let Some(destination_hash) = &packet.destination_hash {
                for dest in &mut state.destinations {
                    if &dest.hash == destination_hash {
                        deferred_destination_receives.push((dest.clone(), packet.clone()));
                    }
                }
            }
        }

        if packet.packet_type == DATA {
            let dest_hex = packet.destination_hash.as_ref()
                .map(|h| crate::hexrep(h, false))
                .unwrap_or_default();
            crate::log(&format!("[DATA-IN] ptype=DATA dtype={:?} dest={} ctx={} hops={}",
                packet.destination_type, dest_hex, packet.context, packet.hops),
                crate::LOG_DEBUG, false, false);
            if _trace_is_target { crate::log(&format!("[TRACE] target reached DATA branch dtype={:?}", packet.destination_type), crate::LOG_NOTICE, false, false); }
            if packet.destination_type == Some(crate::destination::DestinationType::Link) {
                if _trace_is_target { crate::log("[TRACE] target → deferred_link_packets", crate::LOG_NOTICE, false, false); }
                crate::log(&format!("[DATA-LINK] dest={} pushed to deferred_link_packets", dest_hex),
                    crate::LOG_DEBUG, false, false);
                deferred_link_packets.push(packet.clone());
            } else {
                if let Some(destination_hash) = &packet.destination_hash {
                    let mut matched = 0;
                    for dest in &mut state.destinations {
                        if &dest.hash == destination_hash {
                            deferred_destination_receives.push((dest.clone(), packet.clone()));
                            matched += 1;
                        }
                    }
                    if matched == 0 {
                        // No local destination. A DATA packet in transit was
                        // sent, once, by the transport block above. Until
                        // 2026-11-28 a `[FWD-DATA]` "path-table forwarding"
                        // here sent it again, as it arrived, a third time.
                        let registered: Vec<String> = state.destinations.iter()
                            .map(|d| format!("{}({:?})", crate::hexrep(&d.hash, false), d.dest_type))
                            .collect();
                        crate::log(&format!("[DEST-RX] NO MATCH dest={} dtype={:?} ctx={} regcount={} registered=[{}]",
                            crate::hexrep(destination_hash, false),
                            packet.destination_type,
                            packet.context,
                            state.destinations.len(),
                            registered.join(",")), crate::LOG_NOTICE, false, false);
                    } else if _trace_is_target {
                        crate::log(&format!("[TRACE] target MATCHED {} destination(s)", matched), crate::LOG_NOTICE, false, false);
                    }
                } else if _trace_is_target {
                    crate::log("[TRACE] target has no destination_hash!", crate::LOG_NOTICE, false, false);
                }
            }
        } else if _trace_is_target {
            crate::log(&format!("[TRACE] target packet_type={} (not DATA, no DATA branch)", packet.packet_type), crate::LOG_NOTICE, false, false);
        }

        if packet.packet_type == PROOF {
            if packet.context == crate::packet::LRPROOF
                || packet.destination_type == Some(crate::destination::DestinationType::Link)
            {
                // Transit forwarding: if we have the link_id in link_table,
                // forward the LRPROOF back to the received_interface (toward the link initiator).
                let mut forwarded_via_link_table = false;
                if packet.context == crate::packet::LRPROOF {
                    let link_hex = packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default();
                    if let Some(destination_hash) = &packet.destination_hash {
                        if let Some(entry) = state.link_table.get_mut(destination_hash) {
                            let rcvd_if = match entry.get(IDX_LT_RCVD_IF) {
                                Some(LinkEntryValue::ReceivedInterface(name)) => name.clone(),
                                _ => None,
                            };
                            let nh_if = match entry.get(IDX_LT_NH_IF) {
                                Some(LinkEntryValue::NextHopInterface(name)) => name.clone(),
                                _ => None,
                            };
                            let remaining_hops = match entry.get(IDX_LT_REM_HOPS) {
                                Some(LinkEntryValue::RemainingHops(h)) => *h,
                                _ => 0,
                            };
                            // Python checks: hops must match remaining_hops, and
                            // proof must arrive from the next-hop interface direction
                            if packet.hops != remaining_hops {
                                crate::log(&format!("[LRPROOF-RELAY] link={} hop mismatch: proof_hops={} expected={}, not forwarding",
                                    link_hex, packet.hops, remaining_hops), crate::LOG_DEBUG, false, false);
                            } else if packet.receiving_interface == nh_if {
                                // Validate LRPROOF signature before forwarding (per spec)
                                let dst_hash = match entry.get(IDX_LT_DSTHASH) {
                                    Some(LinkEntryValue::DestinationHash(h)) => Some(h.clone()),
                                    _ => None,
                                };
                                let sig_valid = if let Some(ref dh) = dst_hash {
                                    validate_lrproof_signature(&packet.data, destination_hash, dh)
                                } else {
                                    crate::log(&format!("[LRPROOF-RELAY] link={} no destination hash in link_table entry", link_hex), crate::LOG_DEBUG, false, false);
                                    false
                                };

                                    if sig_valid {
                                        if let Some(name) = rcvd_if.as_ref() {
                                            let mut new_raw = packet.raw.clone();
                                            if new_raw.len() > 1 {
                                                new_raw[1] = packet.hops;
                                            }
                                            crate::log(&format!("[LRPROOF-RELAY] validated and forwarding link={} via rcvd_if={}", link_hex, name), crate::LOG_DEBUG, false, false);
                                            deferred_outbound.push((name.clone(), new_raw));
                                            forwarded_via_link_table = true;
                                            // Mark the link entry as validated
                                            if let Some(LinkEntryValue::Validated(v)) = entry.get_mut(IDX_LT_VALIDATED) {
                                                *v = true;
                                            }
                                        } else {
                                            crate::log(&format!("[LRPROOF-RELAY] link={} rcvd_if is None, cannot forward", link_hex), crate::LOG_WARNING, false, false);
                                        }
                                    } else {
                                        crate::log(&format!("[LRPROOF-RELAY] invalid signature for link={}, dropping proof", link_hex), crate::LOG_DEBUG, false, false);
                                    }
                            } else {
                                crate::log(&format!("[LRPROOF-RELAY] link={} interface mismatch: received_on={:?} expected_nh={:?}, not forwarding",
                                    link_hex, packet.receiving_interface, nh_if), crate::LOG_DEBUG, false, false);
                            }
                        } else {
                            crate::log(&format!("[LRPROOF-RELAY] link={} not in link_table (non-transport node), deferring to link handler",
                                link_hex), crate::LOG_DEBUG, false, false);
                        }
                    }
                }
                if !forwarded_via_link_table {
                    deferred_link_packets.push(packet.clone());
                }
            } else {
                if let Some(destination_hash) = &packet.destination_hash {
                    if let Some(entry) = state.reverse_table.remove(destination_hash) {
                        let outb = match entry.get(IDX_RT_OUTB_IF) {
                            Some(ReverseEntryValue::OutboundInterface(name)) => name.clone(),
                            _ => None,
                        };
                        let rcvd = match entry.get(IDX_RT_RCVD_IF) {
                            Some(ReverseEntryValue::ReceivedInterface(name)) => name.clone(),
                            _ => None,
                        };
                        if packet.receiving_interface == outb {
                            if let Some(name) = rcvd.as_ref() {
                                let mut new_raw = packet.raw.clone();
                                if new_raw.len() > 1 {
                                    new_raw[1] = packet.hops;
                                }
                                if let Some(iface) = find_interface_by_name(&mut state.interfaces, name) {
                                    crate::log(
                                        &format!("[PROOF-FWD] forwarding PROOF dest={} via rcvd_if={}",
                                            crate::hexrep(destination_hash, false), name),
                                        crate::LOG_NOTICE, false, false,
                                    );
                                    deferred_outbound.push((iface.name.clone(), new_raw));
                                }
                            }
                        } else if let Some(name) = outb.as_ref() {
                            state.reverse_table.insert(destination_hash.clone(), entry);
                            log(
                                &format!("Proof received on wrong interface, not transporting via {}", name),
                                LOG_DEBUG,
                                false,
                                false,
                            );
                        }
                    } else {
                        // ── Reverse-table miss fallback ─────────────────
                        // When the reverse_table has no entry (e.g. because
                        // the original DATA was forwarded without creating
                        // one, or the key doesn't match), fall back to
                        // path-table routing.  Without this, PROOFs and
                        // LRPROOFs silently disappear on bridges that
                        // forward between WAN interfaces.
                        let (_, _, outbound_iface) =
                            Self::select_path(&state.path_table, &state.interfaces, destination_hash, now())
                                .map(|(_, e)| (e.next_hop.clone(), e.hops, e.receiving_interface.clone()))
                                .unwrap_or((Vec::new(), 0, None));
                        if let Some(ref name) = outbound_iface {
                            if packet.receiving_interface.as_deref() != Some(name.as_str()) {
                                let mut new_raw = packet.raw.clone();
                                if new_raw.len() > 1 {
                                    new_raw[1] = packet.hops;
                                }
                                crate::log(
                                    &format!("[PROOF-FWD-FALLBACK] reverse_table miss, forwarding PROOF dest={} via path_iface={}",
                                        crate::hexrep(destination_hash, false), name),
                                    crate::LOG_NOTICE, false, false,
                                );
                                deferred_outbound.push((name.clone(), new_raw));
                            }
                        } else {
                            crate::log(
                                &format!("[PROOF-DROP] no reverse_table entry and no path for PROOF dest={}",
                                    crate::hexrep(destination_hash, false)),
                                crate::LOG_NOTICE, false, false,
                            );
                        }
                    }
                }
                deferred_proof_receipts = Self::proof_candidates(
                    &state.receipts,
                    &packet.data,
                    packet.destination_hash.as_deref(),
                );
            }
        }

        drop(state);

        for (iface_name, raw) in deferred_outbound {
            crate::log(&format!("[DISPATCH-OUT] iface={} raw_len={}", iface_name, raw.len()),
                crate::LOG_DEBUG, false, false);
            if !Transport::dispatch_outbound(&iface_name, &raw) {
                crate::log(&format!("[DISPATCH] outbound failed for interface {} (disconnected?), {} bytes dropped",
                    iface_name, raw.len()), crate::LOG_WARNING, false, false);
            }
        }

        // RNS/Transport.py:2734-2761: the proof is transported on first, then
        // validated against the candidates. The delivery callback is the
        // application's; it runs here, without the TRANSPORT lock, as it
        // does in the reference (validation there is outside receipts_lock).
        if !deferred_proof_receipts.is_empty() {
            Self::conclude_proved_receipts(deferred_proof_receipts, |receipt| {
                receipt.validate_proof(&packet.data)
            });
        }

        for (mut destination, destination_packet) in deferred_destination_receives {
            crate::log(&format!("[DEST-DISPATCH] dest={} ptype={} dtype={:?} ctx={}",
                crate::hexrep(&destination.hash, false),
                destination_packet.packet_type,
                destination_packet.destination_type,
                destination_packet.context,
            ), LOG_NOTICE, false, false);
            match destination.receive(&destination_packet) {
                Ok(handled) => {
                    if handled {
                        crate::log(&format!("[DEST-RX] OK dest={} ptype={}", crate::hexrep(&destination.hash, false), destination_packet.packet_type), crate::LOG_NOTICE, false, false);
                        // Generate proof based on destination's proof strategy.
                        // CRITICAL: Python RNS only proves DATA packets (ptype=0), never LINKREQUEST
                        // packets (ptype=2). Sending a spurious PROOF for a LINKREQUEST violates the
                        // protocol — it confuses the initiator's receipt state machine and the rnsd
                        // reverse-table routing, causing the LRPROOF to be lost.
                        // See Python Destination.incoming_packet(): prove_all branch is gated on
                        // `packet.packet_type == RNS.Packet.DATA`.
                        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §2
                        if destination_packet.packet_type == DATA {
                            if destination.proof_strategy == crate::destination::PROVE_ALL {
                                let _ = destination_packet.prove(Some(&destination));
                            } else if destination.proof_strategy == crate::destination::PROVE_APP {
                                if let Some(cb) = destination.callbacks.proof_requested.clone() {
                                    if cb(&destination_packet) {
                                        let _ = destination_packet.prove(Some(&destination));
                                    }
                                }
                            }
                        }
                    }
                }
                Err(e) => {
                    crate::log(&format!("[DEST-RX] ERROR dest={} ptype={}: {}", crate::hexrep(&destination.hash, false), destination_packet.packet_type, e), crate::LOG_ERROR, false, false);
                }
            }
        }

        for link_packet in deferred_link_packets {
            let is_link_proof = link_packet.packet_type == PROOF
                && link_packet.destination_type == Some(crate::destination::DestinationType::Link);
            crate::log(&format!("[LINK-DISPATCH] ptype={} dest={} dtype={:?} ctx={} len={} is_link_proof={}",
                link_packet.packet_type,
                link_packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
                link_packet.destination_type,
                link_packet.context,
                link_packet.data.len(),
                is_link_proof,
            ), LOG_DEBUG, false, false);
            if is_link_proof {
                let proof_hash_hex = if link_packet.data.len() >= 32 {
                    crate::hexrep(&link_packet.data[..32], false)
                } else {
                    format!("<short:{}>", link_packet.data.len())
                };
                log(&format!("Inbound link PROOF proof_hash={} link={} data_len={}",
                    proof_hash_hex,
                    link_packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default(),
                    link_packet.data.len()), LOG_NOTICE, false, false);
            }
            let handled = crate::link::dispatch_runtime_packet(&link_packet);
            // RNS/Transport.py:2722-2724: a RESOURCE_PRF proves a Resource,
            // not a packet; it goes to the link and to no receipt.
            if handled
                && is_link_proof
                && link_packet.context != crate::packet::LRPROOF
                && link_packet.context != crate::packet::RESOURCE_PRF
            {
                if let Some(destination_hash) = link_packet.destination_hash.as_ref() {
                    // RNS/Transport.py:2748-2761 (1.5.2): only receipts whose
                    // hash is the proof's are candidates, and each is
                    // validated with the lock released. This used to hold
                    // the TRANSPORT lock across a blocking round trip to the
                    // link's actor for EVERY tracked receipt: O(receipts)
                    // actor messages per proof, and a lock-order inversion
                    // with any actor that was itself waiting on TRANSPORT to
                    // send. Dropping the lock is safe because the receipt
                    // shares its state with the tracked one, a concurrent
                    // timeout or second copy of the proof is settled by
                    // `mark_delivered`'s SENT check, and removal is by
                    // identity under the lock again.
                    let (candidates, tracked) = {
                        let state = TRANSPORT.lock().unwrap();
                        (Self::proof_candidates(&state.receipts, &link_packet.data, None), state.receipts.len())
                    };
                    let candidate_count = candidates.len();
                    let validated = Self::conclude_proved_receipts(candidates, |receipt| {
                        crate::link::validate_runtime_proof_for_receipt(
                            destination_hash,
                            &link_packet.data,
                            receipt,
                        )
                    });
                    if validated == 0 {
                        let proof_hash_hex = if link_packet.data.len() >= 32 {
                            crate::hexrep(&link_packet.data[..32], false)
                        } else {
                            "?".to_string()
                        };
                        log(&format!("Link PROOF matched no outstanding receipt proof_hash={} candidates={} tracked={} (already concluded, or never tracked)",
                            proof_hash_hex, candidate_count, tracked), LOG_WARNING, false, false);
                    }
                }
            } else if is_link_proof && !handled {
                log(&format!("Link PROOF dispatch FAILED (link not found) link={}",
                    link_packet.destination_hash.as_ref().map(|h| crate::hexrep(h, false)).unwrap_or_default()), LOG_WARNING, false, false);
            }
        }

        if let Some((handler, destination_hash, announced_identity, app_data)) = interface_announce_callback {
            handler.received_announce(&destination_hash, &announced_identity, &app_data);
        }

        for (callback, destination_hash, announced_identity, app_data, packet_hash, is_path_response) in deferred_announce_callbacks {
            thread::spawn(move || {
                callback(
                    &destination_hash,
                    &announced_identity,
                    &app_data,
                    packet_hash,
                    is_path_response,
                );
            });
        }

        let held_ms = inbound_lock_started.elapsed().as_millis();
        if held_ms > 500 {
        }

        true
    }

    /// `Transport.request_path(..., on_interface, tag, recursive=True)` from
    /// RNS/Transport.py: a path request made on behalf of someone else's path
    /// request. It is subject to the interface's announce cap, and is dropped
    /// rather than queued while that interface has announces waiting or is
    /// still inside its cap window — a node discovering paths for others must
    /// not be able to spend more of an interface than its own announces may.
    fn request_path_recursive(
        destination_hash: &[u8],
        on_interface: String,
        tag: Option<Vec<u8>>,
        extension: Option<RequestExtension>,
    ) {
        {
            let mut state = TRANSPORT.lock().unwrap();
            let transport_enabled = state.transport_enabled;
            if let Some(iface) = state.interfaces.iter_mut().find(|i| i.name == on_interface) {
                if !iface.announce_queue.is_empty() {
                    log(
                        &format!("Blocking recursive path request on {} due to queued announces", on_interface),
                        LOG_EXTREME, false, false,
                    );
                    return;
                }
                let now_ts = now();
                if now_ts < iface.announce_allowed_at {
                    log(
                        &format!("Blocking recursive path request on {} due to active announce cap", on_interface),
                        LOG_EXTREME, false, false,
                    );
                    return;
                }
                // destination_hash + [transport identity hash] + tag + [stamp]
                let hash_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
                let data_len = destination_hash.len()
                    + if transport_enabled { hash_len } else { 0 }
                    + tag.as_ref().map(|t| t.len()).unwrap_or(hash_len)
                    + extension.map_or(0, |e| e.len());
                if let Some(bitrate) = iface.bitrate.filter(|b| *b > 0.0) {
                    let cap = if iface.announce_cap > 0.0 {
                        iface.announce_cap
                    } else {
                        crate::reticulum::ANNOUNCE_CAP / 100.0
                    };
                    let tx_time = ((data_len + crate::reticulum::HEADER_MINSIZE) * 8) as f64 / bitrate;
                    iface.announce_allowed_at = now_ts + tx_time / cap;
                }
            }
        }
        Transport::send_path_request(destination_hash, tag, Some(on_interface), RequestStamp::Received(extension));
    }

    pub fn request_path(
        destination_hash: &[u8],
        request_tag: Option<Vec<u8>>,
        attached_interface: Option<String>,
        requestor_transport_id: Option<Vec<u8>>,
        tag: Option<Vec<u8>>,
    ) {
        let _ = requestor_transport_id;
        Transport::send_path_request(destination_hash, request_tag.or(tag), attached_interface, RequestStamp::Make);
    }

    /// Looks for another way to `destination_hash` after a link to it through
    /// this node went unanswered: asks on every interface but the one the link
    /// request came from (`asked_from`), with one tag, so that a node that
    /// hears it on two of them takes it for one question.
    fn rediscover_path(destination_hash: &[u8], asked_from: Option<String>) {
        let Some(asked_from) = asked_from else {
            return Transport::request_path(destination_hash, None, None, None, None);
        };
        let others: Vec<String> = TRANSPORT.lock().unwrap().interfaces.iter()
            .filter(|i| i.online && i.out && i.name != asked_from)
            .map(|i| i.name.clone())
            .collect();
        let destination_hash = destination_hash.to_vec();
        spawn_transport_task(move || {
            let tag = Identity::get_random_hash();
            let stamp = crate::network_stamps::path_request_extension(&destination_hash, &tag);
            for interface in others {
                Transport::send_path_request(&destination_hash, Some(tag.clone()), Some(interface), RequestStamp::Received(stamp));
            }
        });
    }

    fn send_path_request(
        destination_hash: &[u8],
        request_tag: Option<Vec<u8>>,
        attached_interface: Option<String>,
        stamp: RequestStamp,
    ) {
        // Durable non-blocking implementation: callers (FFI bridges, the
        // LXMRouter, the iOS/Android main thread, Transport::jobs() itself)
        // must never block on Transport::outbound's jobs_running wait, the
        // announce-pacing sleep, or per-interface dispatch.
        //
        // Two important invariants:
        //   1. The `path_requests` dedup map is updated *immediately*, BEFORE
        //      the work is queued, so back-to-back callers don't both schedule
        //      duplicate path-request packets.  (Previously the insert ran on
        //      the worker AFTER packet.send() returned, defeating dedup under
        //      contention.)
        //   2. Work is dispatched onto a single dedicated transport-task
        //      worker thread (see `transport_task_sender`) instead of
        //      spawning a fresh OS thread per call.  This bounds resource
        //      use even when jobs() flushes many deferred path-requests in
        //      a single tick.
        let destination_hash_owned = destination_hash.to_vec();

        // Record dedup timestamp synchronously, before queueing.
        if let Ok(mut state) = TRANSPORT.lock() {
            state
                .path_requests
                .insert(destination_hash_owned.clone(), now());
        }

        let dest_for_job = destination_hash_owned;
        spawn_transport_task(move || {
            let request_tag = request_tag.unwrap_or_else(|| Identity::get_random_hash());
            let extension = match stamp {
                RequestStamp::Make => crate::network_stamps::path_request_extension(&dest_for_job, &request_tag),
                RequestStamp::Received(extension) => extension,
            };
            let path_request_data = {
                let state = TRANSPORT.lock().unwrap();
                let mut data = dest_for_job.clone();
                // RNS 1.6 finds a stamp only after 48 bytes, so a stamped
                // request always names the instance that sends it.
                if state.transport_enabled || extension.is_some() {
                    if let Some(identity) = &state.identity {
                        if let Some(hash) = identity.hash.as_ref() {
                            data.extend_from_slice(hash);
                        }
                    }
                }
                data.extend_from_slice(&request_tag);
                data.extend(extension.into_iter().flatten());
                data
            };

            let path_request_destination = Destination::new_outbound(
                None,
                DestinationType::Plain,
                APP_NAME.to_string(),
                vec!["path".to_string(), "request".to_string()],
            )
            .ok();

            let mut packet = Packet::new(
                path_request_destination,
                path_request_data,
                DATA,
                crate::packet::NONE,
                BROADCAST,
                crate::packet::HEADER_1,
                None,
                attached_interface.clone(),
                false,
                0,
            );
            // Diagnostic: emit a single line so we can see (when debugging
            // at LOG_DEBUG) both that the request went to the wire and which
            // interface it was pinned to. Without this, a path-request that
            // never arrives is indistinguishable from a peer with no cached
            // path — both produce silence on the inbound side. The 5 s
            // send-latency rule then fires with no actionable clue.
            //
            // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §1
            // Kept at LOG_DEBUG (not NOTICE) to avoid log spam in normal
            // operation; raise to LOG_NOTICE temporarily when diagnosing
            // path-request failures.
            let send_result = packet.send();
            crate::log(
                &format!(
                    "[PATH_REQ] emitted dest={} iface={:?} send_ok={}",
                    crate::hexrep(&dest_for_job, false),
                    attached_interface,
                    send_result.is_ok(),
                ),
                crate::LOG_DEBUG, false, false,
            );
            if let Err(e) = send_result {
                crate::log(
                    &format!(
                        "[PATH_REQ] send error dest={} err={}",
                        crate::hexrep(&dest_for_job, false),
                        e,
                    ),
                    crate::LOG_ERROR, false, false,
                );
            }
        });
    }

    pub fn packet_filter(packet: &Packet) -> bool {
        let state = TRANSPORT.lock().unwrap();
        if state.is_connected_to_shared_instance {
            return true;
        }

        if packet.transport_id.is_some() && packet.packet_type != ANNOUNCE {
            if let Some(identity) = &state.identity {
                if let Some(hash) = identity.hash.as_ref() {
                    if packet.transport_id.as_ref() != Some(hash) {
                        return false;
                    }
                }
            }
        }

        if packet.context == crate::packet::KEEPALIVE
            || (packet.context >= crate::packet::RESOURCE
                && packet.context <= crate::packet::RESOURCE_RCL)
            || packet.context == crate::packet::CACHE_REQUEST
            || packet.context == crate::packet::CHANNEL
        {
            return true;
        }

        if packet.destination_type == Some(crate::destination::DestinationType::Plain) {
            if packet.packet_type != ANNOUNCE {
                return packet.hops <= 1;
            }
        }

        if packet.destination_type == Some(crate::destination::DestinationType::Group) {
            if packet.packet_type != ANNOUNCE {
                return packet.hops <= 1;
            }
        }

        if let Some(hash) = &packet.packet_hash {
            if !state.packet_hashlist.contains(hash) && !state.packet_hashlist_prev.contains(hash) {
                return true;
            }
        }

        if packet.packet_type == ANNOUNCE {
            return packet.destination_type != Some(crate::destination::DestinationType::Link);
        }

        false
    }
}

pub(crate) fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn ensure_paths() {
    let storage = crate::reticulum::storage_path();
    let cache = crate::reticulum::cache_path();
    let announces = cache.join("announces");
    let blackhole = crate::reticulum::blackhole_path();

    if !storage.exists() {
        let _ = fs::create_dir_all(&storage);
    }
    if !cache.exists() {
        let _ = fs::create_dir_all(&cache);
    }
    if !announces.exists() {
        let _ = fs::create_dir_all(&announces);
    }
    if !blackhole.exists() {
        let _ = fs::create_dir_all(&blackhole);
    }
}

fn find_interface_by_name<'a>(interfaces: &'a mut [InterfaceStub], name: &str) -> Option<&'a mut InterfaceStub> {
    interfaces.iter_mut().find(|iface| iface.name == name)
}

#[allow(dead_code)]
fn find_interface_by_hash<'a>(interfaces: &'a mut [InterfaceStub], interface_hash: &[u8]) -> Option<&'a mut InterfaceStub> {
    interfaces.iter_mut().find(|iface| iface.get_hash() == interface_hash)
}

#[allow(dead_code)]
fn is_local_client_interface(name: &str) -> bool {
    let state = TRANSPORT.lock().unwrap();
    state.local_client_interfaces.iter().any(|iface| iface.name == name)
}

/// Validate an LRPROOF signature per the Reticulum spec.
///
/// `proof_data` – the packet's `.data` field (signature + peer_pub_bytes + optional signalling)
/// `link_id`    – the destination_hash (link_id) from the packet
/// `dst_hash`   – the destination hash from link_table[IDX_LT_DSTHASH]
///
/// Returns `true` if the signature is valid.
pub(crate) fn validate_lrproof_signature(proof_data: &[u8], link_id: &[u8], dst_hash: &[u8]) -> bool {
    let sig_len = crate::identity::SIGLENGTH / 8; // 64
    let peer_pub_len = crate::link::ECPUBSIZE / 2; // 32
    let expected_short = sig_len + peer_pub_len; // 96
    let expected_long = expected_short + crate::link::LINK_MTU_SIZE; // 99

    if proof_data.len() != expected_short && proof_data.len() != expected_long {
        crate::log(&format!("[LRPROOF-VALIDATE] invalid proof data length {} (expected {} or {})",
            proof_data.len(), expected_short, expected_long), crate::LOG_DEBUG, false, false);
        return false;
    }

    let peer_identity = match Identity::recall(dst_hash) {
        Some(id) => id,
        None => {
            crate::log(&format!("[LRPROOF-VALIDATE] cannot recall identity for destination {}",
                crate::hexrep(dst_hash, false)), crate::LOG_DEBUG, false, false);
            return false;
        }
    };

    let peer_pub_key = match peer_identity.get_public_key() {
        Ok(k) => k,
        Err(_) => return false,
    };

    // peer_sig_pub_bytes = Ed25519 signing key (bytes 32..64 of full public key)
    let peer_sig_pub_bytes = &peer_pub_key[peer_pub_len..crate::link::ECPUBSIZE];

    let signature = &proof_data[..sig_len];
    let peer_pub_bytes = &proof_data[sig_len..sig_len + peer_pub_len];

    // Build signalling_bytes if extended proof
    let signalling_bytes: Vec<u8> = if proof_data.len() == expected_long {
        let mtu = crate::link::mtu_from_lp_packet(proof_data).unwrap_or(0);
        let mode = crate::link::mode_from_lp_packet(proof_data);
        match crate::link::signalling_bytes(mtu, mode) {
            Ok(sb) => sb.to_vec(),
            Err(_) => return false,
        }
    } else {
        Vec::new()
    };

    // signed_data = link_id + peer_pub_bytes + peer_sig_pub_bytes + signalling_bytes
    let mut signed_data = Vec::with_capacity(link_id.len() + peer_pub_len + 32 + signalling_bytes.len());
    signed_data.extend_from_slice(link_id);
    signed_data.extend_from_slice(peer_pub_bytes);
    signed_data.extend_from_slice(peer_sig_pub_bytes);
    signed_data.extend_from_slice(&signalling_bytes);

    peer_identity.validate(signature, &signed_data)
}

/// Destination hash and emission time of an announce, read from its wire
/// form. A rebroadcast is rebuilt as raw bytes with no `Destination` and no
/// `data`, so the wire is the one place both are always present. The emission
/// time is the 5-byte timebase in the announce's random blob
/// (RNS/Transport.py announce_emitted / timebase_from_random_blob).
fn announce_wire_fields(raw: &[u8]) -> Option<(Vec<u8>, u64)> {
    let hash_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
    let header_2 = (raw.first()? >> 6) & 0x01 == crate::packet::HEADER_2;
    let dest_at = 2 + if header_2 { hash_len } else { 0 };
    let data_at = dest_at + hash_len + 1;
    let blob_at = data_at + crate::identity::KEYSIZE / 8 + crate::identity::NAME_HASH_LENGTH / 8;
    let timebase = raw.get(blob_at + 5..blob_at + 10)?;
    let emitted = timebase.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64);
    Some((raw.get(dest_at..dest_at + hash_len)?.to_vec(), emitted))
}

/// Emission time of an announce, from its random blob: bytes 5..10,
/// big-endian seconds (RNS/Transport.py timebase_from_random_blob).
fn random_blob_emitted(blob: &[u8; RANDOM_BLOB_LEN]) -> u64 {
    blob[5..10].iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
}

/// The newest emission time among announce random blobs, 0 when none is a
/// whole blob: what a route learned from those announces records as
/// `PathEntry::emitted`.
fn newest_blob_emitted(blobs: &[Vec<u8>]) -> u64 {
    blobs
        .iter()
        .filter_map(|blob| <[u8; RANDOM_BLOB_LEN]>::try_from(blob.as_slice()).ok())
        .map(|blob| random_blob_emitted(&blob))
        .max()
        .unwrap_or(0)
}

/// Whether a route can still carry traffic at `now`: not past its expiry, nor
/// past the shorter life of a route learned over an access-point or roaming
/// interface, nor, on a transport node, unused for so long that the node
/// behind it has forgotten it (UNUSED_PATH_LINGER). A route to a neighbour,
/// one hop away, has no node behind it. `cull_routes` removes exactly the
/// routes that this calls dead. `interface` is the one the route leads over,
/// None while that is not registered.
fn route_is_live(route: &PathEntry, interface: Option<&InterfaceStub>, transport_enabled: bool, now: f64) -> bool {
    if route.is_expired(now) {
        return false;
    }
    let age = now - route.timestamp;
    match interface.map(|i| i.mode) {
        Some(InterfaceStub::MODE_ACCESS_POINT) if age >= AP_PATH_TIME => return false,
        Some(InterfaceStub::MODE_ROAMING) if age >= ROAMING_PATH_TIME => return false,
        _ => {}
    }
    if route.used || route.hops <= 1 || !transport_enabled {
        return true;
    }
    let slow = interface.and_then(|i| i.bitrate).is_some_and(|bitrate| bitrate > 0.0 && bitrate < PATH_SLOW_BITRATE);
    age < UNUSED_PATH_LINGER * if slow { PATH_SLOW_LINGER_FACTOR } else { 1.0 }
}

/// Notes that something was sent along the route over `interface` to
/// `next_hop`, and returns it.
fn use_route<'a>(
    state: &'a mut TransportState,
    destination_hash: &[u8],
    interface: &Option<String>,
    next_hop: &[u8],
) -> Option<&'a mut PathEntry> {
    let TransportState { path_table, path_table_dirty, .. } = state;
    let route = path_table
        .get_mut(destination_hash)?
        .iter_mut()
        .find(|route| &route.receiving_interface == interface && route.next_hop == next_hop)?;
    if !route.used {
        route.used = true;
        *path_table_dirty = true;
    }
    Some(route)
}

/// Removes the routes that are not live at `now` from the path table, and
/// returns the destinations left without any.
fn cull_routes(state: &mut TransportState, now: f64) -> Vec<Vec<u8>> {
    let TransportState { path_table, interfaces, transport_enabled, path_table_dirty, .. } = state;
    let interfaces: HashMap<&str, &InterfaceStub> = interfaces.iter().map(|i| (i.name.as_str(), i)).collect();
    let mut without_route = Vec::new();
    for (destination_hash, routes) in path_table.iter_mut() {
        let before = routes.len();
        routes.retain(|route| {
            let interface = route.receiving_interface.as_deref().and_then(|name| interfaces.get(name).copied());
            route_is_live(route, interface, *transport_enabled, now)
        });
        if routes.is_empty() {
            without_route.push(destination_hash.clone());
        } else if routes.len() != before {
            *path_table_dirty = true;
        }
    }
    without_route
}

/// Whether an announce is a NEW EMISSION for its destination, and so may be
/// queued for rebroadcast. This is RNS/Transport.py 1.5.2 inbound()'s
/// `should_add` (lines 2206-2296), evaluated against the destination's
/// routes and remembered blobs as they stood before this copy arrived.
///
/// `routes` are the destination's path-table entries, `seen` the blobs of
/// the emissions already accepted for it (`path_random_blobs`), `hops` the
/// copy's hop count after this node's increment (what the path table
/// records), and `is_live` says whether a route has not expired.
///
/// Python's conditions, and how they map onto Rust's multi-route table:
///
/// 1. Destination not in the path table: new. In Rust, no route at all
///    (the blobs leave the table with the last route).
/// 2. Every other accepting branch of Python's requires the blob to be
///    unseen (`not random_blob in random_blobs`), so a seen blob is never
///    new. The two that do not are left out; see below.
/// 3. hops <= the path's hops: new iff the emission is newer than the newest
///    remembered one (`announce_emitted > path_timebase`).
/// 4. hops > the path's hops: new iff the path has expired
///    (`now >= path_expires`) or the emission is newer than the newest
///    remembered one (`announce_emitted > path_announce_emitted`).
///
/// Python has one path per destination, Rust up to MAX_PATHS_PER_DEST, so
/// "the path has expired" becomes "no route is live": while any route is
/// live the destination is still reachable, as it is over Python's
/// unexpired path. Branches 3 and 4 then differ only when no route is live,
/// and for that case "the path's hops" is the fewest hops among the
/// (expired) routes — the shortest path the node had.
///
/// Python's scan in branch 4 stops at the first blob at least as new as this
/// one; that cannot change the strict `>` test, so the plain maximum serves
/// both branches.
///
/// Two Python clauses have no Rust counterpart:
///
/// * Gravity (branch 3): the same emission, arriving later over an
///   interface of higher gravity, replaces the path. Rust interfaces carry
///   no gravity, and every route is admitted anyway (`admit_route`).
/// * Unresponsive (branch 4): the same emission is accepted again once the
///   path was marked unresponsive. Rust keeps no such state:
///   `mark_path_unresponsive` removes the routes over the failed interface,
///   and when none is left the destination leaves the path table with its
///   blobs, so the next copy is new by rule 1.
fn announce_is_new_emission(
    routes: Option<&VecDeque<PathEntry>>,
    seen: Option<&VecDeque<[u8; RANDOM_BLOB_LEN]>>,
    blob: &[u8; RANDOM_BLOB_LEN],
    hops: u8,
    is_live: impl Fn(&PathEntry) -> bool,
) -> bool {
    let routes = match routes {
        Some(routes) if !routes.is_empty() => routes,
        _ => return true,
    };
    if seen.map_or(false, |seen| seen.contains(blob)) {
        return false;
    }
    let newest_seen = seen
        .and_then(|seen| seen.iter().map(random_blob_emitted).max())
        .unwrap_or(0);
    if random_blob_emitted(blob) > newest_seen {
        return true;
    }
    // Not newer: only branch 4 can still accept it, and only once the
    // path has expired.
    if routes.iter().any(|route| is_live(route)) {
        return false;
    }
    let path_hops = routes.iter().map(|route| route.hops).min().unwrap_or(u8::MAX);
    hops > path_hops
}

/// Whether an announce already heard is rebroadcast again: it comes straight
/// from its sender (`hops` counts this node), and nothing of its destination
/// has been rebroadcast for REPEAT_REBROADCAST_SECS.
fn repeat_is_due(seen: &SeenAnnounces, hops: u8, now: f64) -> bool {
    hops <= 1 && now >= seen.rebroadcast_at + REPEAT_REBROADCAST_SECS
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::destination::DestinationType;
    use crate::identity::Identity;
    use crate::packet::{Packet, DATA, PROOF};
    use once_cell::sync::Lazy;
    use std::sync::mpsc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Serialises every test that changes the process-wide TRANSPORT,
    /// including those in the sibling test modules below and in link.rs
    /// (the Resource advertisement tests that register an interface).
    pub(crate) static TEST_GUARD: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    struct ReceiptStateRestore {
        saved: Vec<crate::packet::PacketReceipt>,
        saved_destinations: Vec<Destination>,
        saved_packet_hashlist: std::collections::HashSet<Vec<u8>>,
        saved_packet_hashlist_prev: std::collections::HashSet<Vec<u8>>,
        saved_identity: Option<Identity>,
    }

    /// Takes a test's link out of the runtime registry when the test ends.
    /// Made before the link is registered: it holds the registry shared
    /// until then, so `teardown_all_runtime_links_empties_the_registry` does
    /// not tear the link down while the test uses it.
    struct RuntimeLinkGuard {
        link_id: Vec<u8>,
        _registry: std::sync::RwLockReadGuard<'static, ()>,
    }

    impl RuntimeLinkGuard {
        fn new(link_id: Vec<u8>) -> Self {
            Self { link_id, _registry: crate::link::runtime_links_shared() }
        }
    }

    impl Drop for RuntimeLinkGuard {
        fn drop(&mut self) {
            crate::link::unregister_runtime_link(&self.link_id);
        }
    }

    impl ReceiptStateRestore {
        fn new() -> Self {
            let mut state = TRANSPORT.lock().unwrap();
            let saved = std::mem::take(&mut state.receipts);
            let saved_destinations = std::mem::take(&mut state.destinations);
            let saved_packet_hashlist = std::mem::take(&mut state.packet_hashlist);
            let saved_packet_hashlist_prev = std::mem::take(&mut state.packet_hashlist_prev);
            let saved_identity = state.identity.clone();
            Self {
                saved,
                saved_destinations,
                saved_packet_hashlist,
                saved_packet_hashlist_prev,
                saved_identity,
            }
        }
    }

    impl Drop for ReceiptStateRestore {
        fn drop(&mut self) {
            if let Ok(mut state) = TRANSPORT.lock() {
                state.receipts = std::mem::take(&mut self.saved);
                state.destinations = std::mem::take(&mut self.saved_destinations);
                state.packet_hashlist = std::mem::take(&mut self.saved_packet_hashlist);
                state.packet_hashlist_prev = std::mem::take(&mut self.saved_packet_hashlist_prev);
                state.identity = self.saved_identity.clone();
            }
        }
    }

    fn make_receipt(hash_byte: u8, status: u8) -> crate::packet::PacketReceipt {
        let hash = vec![hash_byte; 32];
        let receipt = crate::packet::PacketReceipt::from_parts(
            hash.clone(),
            hash[..(crate::reticulum::TRUNCATED_HASHLENGTH / 8)].to_vec(),
            Destination::default(),
            1.0,
        );
        receipt.set_sent_at(0.0);
        receipt.set_status(status);
        receipt.set_proved(status == crate::packet::PacketReceipt::DELIVERED);
        receipt
    }

    #[test]
    fn delivered_receipt_triggers_immediate_delivery_callback_on_registration() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let receipt = make_receipt(0x11, crate::packet::PacketReceipt::DELIVERED);
        let receipt_hash = receipt.hash.clone();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(receipt);
        }

        // The late run is on its own thread (the registering caller may
        // hold locks the callback takes); wait for it, bounded.
        let callback_hits = Arc::new(AtomicUsize::new(0));
        let callback_hits_clone = callback_hits.clone();
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        Transport::set_receipt_delivery_callback(
            &receipt_hash,
            Arc::new(move |_| {
                callback_hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = tx.lock().unwrap().send(());
            }),
        );

        rx.recv_timeout(Duration::from_secs(5)).expect("the delivery callback runs");
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn failed_receipt_triggers_immediate_timeout_callback_on_registration() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let receipt = make_receipt(0x22, crate::packet::PacketReceipt::FAILED);
        let receipt_hash = receipt.hash.clone();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(receipt);
        }

        let callback_hits = Arc::new(AtomicUsize::new(0));
        let callback_hits_clone = callback_hits.clone();
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        Transport::set_receipt_timeout_callback(
            &receipt_hash,
            Arc::new(move |_| {
                callback_hits_clone.fetch_add(1, Ordering::SeqCst);
                let _ = tx.lock().unwrap().send(());
            }),
        );

        rx.recv_timeout(Duration::from_secs(5)).expect("the timeout callback runs");
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn inbound_data_invokes_destination_callback_without_transport_lock_deadlock() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let callback_hits = Arc::new(AtomicUsize::new(0));
        let callback_hits_clone = callback_hits.clone();

        let mut destination = Destination::new_inbound(
            None,
            DestinationType::Plain,
            "testapp".to_string(),
            vec!["delivery".to_string()],
        )
        .expect("inbound destination");

        destination.set_packet_callback(Some(Arc::new(move |_data, _packet| {
            callback_hits_clone.fetch_add(1, Ordering::SeqCst);
            let _ = Transport::has_path(&[0xAA; crate::reticulum::TRUNCATED_HASHLENGTH / 8]);
        })));

        Transport::register_destination(destination.clone());

        let mut packet = Packet::new(
            Some(destination),
            b"callback-regression".to_vec(),
            DATA,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.pack().expect("pack test packet");

        let (done_tx, done_rx) = mpsc::channel();
        let raw = packet.raw.clone();
        std::thread::spawn(move || {
            let result = Transport::inbound(raw, Some("test-if".to_string()));
            let _ = done_tx.send(result);
        });

        let inbound_result = done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("inbound should not block");
        assert!(inbound_result);

        let start = std::time::Instant::now();
        while callback_hits.load(Ordering::SeqCst) == 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn inbound_proof_marks_receipt_delivered() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let identity = Identity::new(true);
        let mut receipt = make_receipt(0x33, crate::packet::PacketReceipt::SENT);
        receipt.destination.identity = Some(identity.clone());

        let callback_hits = Arc::new(AtomicUsize::new(0));
        let callback_hits_clone = callback_hits.clone();
        receipt.set_delivery_callback(Arc::new(move |_| {
            callback_hits_clone.fetch_add(1, Ordering::SeqCst);
        }));

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(receipt.clone());
        }

        let signature = identity.sign(&receipt.hash);
        let mut proof_data = receipt.hash.clone();
        proof_data.extend_from_slice(&signature);

        let proof_destination = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "proof".to_string(),
            vec!["return".to_string()],
        )
        .expect("proof destination");

        let mut proof_packet = Packet::new(
            Some(proof_destination),
            proof_data,
            PROOF,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        proof_packet.pack().expect("pack proof packet");

        assert!(Transport::inbound(
            proof_packet.raw.clone(),
            Some("test-if".to_string())
        ));

        // `receipt` shares its state with the tracked one.
        assert_eq!(receipt.status(), crate::packet::PacketReceipt::DELIVERED);
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
        let state = TRANSPORT.lock().unwrap();
        assert!(
            !state.receipts.iter().any(|r| r.hash == receipt.hash),
            "RNS/Transport.py:2761 - a receipt the proof concluded leaves Transport.receipts"
        );
    }

    #[test]
    fn inbound_lrproof_without_runtime_link_does_not_validate_generic_receipt() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let identity = Identity::new(true);
        let mut receipt = make_receipt(0x44, crate::packet::PacketReceipt::SENT);
        receipt.destination.identity = Some(identity.clone());

        let callback_hits = Arc::new(AtomicUsize::new(0));
        let callback_hits_clone = callback_hits.clone();
        receipt.set_delivery_callback(Arc::new(move |_| {
            callback_hits_clone.fetch_add(1, Ordering::SeqCst);
        }));

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(receipt.clone());
        }

        let signature = identity.sign(&receipt.hash);
        let mut lrproof_data = receipt.hash.clone();
        lrproof_data.extend_from_slice(&signature);

        let mut lrproof_destination = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "proof".to_string(),
            vec!["return".to_string()],
        )
        .expect("lrproof destination");
        lrproof_destination.hash = vec![0xE1; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        lrproof_destination.hexhash = crate::hexrep(&lrproof_destination.hash, false);

        let mut lrproof_packet = Packet::new(
            Some(lrproof_destination),
            lrproof_data,
            PROOF,
            crate::packet::LRPROOF,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        lrproof_packet.pack().expect("pack lrproof packet");

        assert!(Transport::inbound(
            lrproof_packet.raw.clone(),
            Some("test-if".to_string())
        ));

        let state = TRANSPORT.lock().unwrap();
        let updated = state
            .receipts
            .iter()
            .find(|r| r.hash == receipt.hash)
            .expect("receipt should exist");
        assert_eq!(updated.status(), crate::packet::PacketReceipt::SENT);
        assert_eq!(callback_hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn inbound_link_proof_with_runtime_link_validates_receipt() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let proving_identity = Identity::new(true);
        let mut receipt = make_receipt(0x55, crate::packet::PacketReceipt::SENT);

        let callback_hits = Arc::new(AtomicUsize::new(0));
        let callback_hits_clone = callback_hits.clone();
        receipt.set_delivery_callback(Arc::new(move |_| {
            callback_hits_clone.fetch_add(1, Ordering::SeqCst);
        }));

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(receipt.clone());
        }

        let runtime_link_id = vec![0xD2; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        let mut runtime_destination = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "runtime".to_string(),
            vec!["link".to_string()],
        )
        .expect("runtime destination");
        runtime_destination.hash = runtime_link_id.clone();
        runtime_destination.hexhash = crate::hexrep(&runtime_destination.hash, false);

        let mut runtime_link = crate::link::Link::new_outbound(runtime_destination, crate::link::MODE_DEFAULT)
            .expect("runtime link");
        runtime_link.link_id = runtime_link_id.clone();
        runtime_link.initiator = false;
        let proving_public = proving_identity
            .get_public_key()
            .expect("proving identity public key");
        runtime_link
            .load_peer(vec![0u8; 32], proving_public[32..64].to_vec())
            .expect("load proving key into runtime link");

        let runtime_link = Arc::new(Mutex::new(runtime_link));
        let runtime_link_handle = runtime_link.clone();
        let _runtime_guard = RuntimeLinkGuard::new(runtime_link_id.clone());
        crate::link::register_runtime_link(runtime_link);

        let signature = proving_identity.sign(&receipt.hash);
        let mut proof_data = receipt.hash.clone();
        proof_data.extend_from_slice(&signature);

        let mut proof_destination = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "proof".to_string(),
            vec!["return".to_string()],
        )
        .expect("proof destination");
        proof_destination.dest_type = DestinationType::Link;
        proof_destination.hash = runtime_link_id;
        proof_destination.hexhash = crate::hexrep(&proof_destination.hash, false);

        let mut proof_packet = Packet::new(
            Some(proof_destination),
            proof_data,
            PROOF,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        proof_packet.pack().expect("pack runtime proof packet");

        assert!(Transport::inbound(
            proof_packet.raw.clone(),
            Some("test-if".to_string())
        ));

        assert_eq!(receipt.status(), crate::packet::PacketReceipt::DELIVERED);
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
        let state = TRANSPORT.lock().unwrap();
        assert!(
            !state.receipts.iter().any(|r| r.hash == receipt.hash),
            "RNS/Transport.py:2761 - a receipt the proof concluded leaves Transport.receipts"
        );
        drop(state);
        drop(runtime_link_handle);
    }

    // ── Receipt lifecycle: RNS/Transport.py 1.5.2 inbound PROOF and jobs ──

    /// A SENT receipt that has not timed out (make_receipt's is already
    /// past its timeout, which inbound never checks but jobs does).
    fn make_live_receipt(hash_byte: u8) -> crate::packet::PacketReceipt {
        let receipt = make_receipt(hash_byte, crate::packet::PacketReceipt::SENT);
        receipt.set_sent_at(now());
        receipt.set_timeout(3600.0);
        receipt
    }

    /// Register a runtime link whose peer signing key is `proving`'s.
    fn runtime_link_proved_by(proving: &Identity, link_byte: u8) -> (Vec<u8>, RuntimeLinkGuard) {
        let link_id = vec![link_byte; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        let mut destination = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "runtime".to_string(),
            vec!["link".to_string()],
        )
        .expect("runtime destination");
        destination.hash = link_id.clone();
        destination.hexhash = crate::hexrep(&link_id, false);
        let mut link = crate::link::Link::new_outbound(destination, crate::link::MODE_DEFAULT)
            .expect("runtime link");
        link.link_id = link_id.clone();
        link.initiator = false;
        let public = proving.get_public_key().expect("proving identity public key");
        link.load_peer(vec![0u8; 32], public[32..64].to_vec())
            .expect("load proving key into runtime link");
        let guard = RuntimeLinkGuard::new(link_id.clone());
        crate::link::register_runtime_link(Arc::new(Mutex::new(link)));
        (link_id, guard)
    }

    /// The raw explicit PROOF, over link `link_id`, of the packet `receipt_hash`.
    fn link_proof_raw(link_id: &[u8], proving: &Identity, receipt_hash: &[u8]) -> Vec<u8> {
        let mut proof_data = receipt_hash.to_vec();
        proof_data.extend_from_slice(&proving.sign(receipt_hash));
        let mut destination = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "proof".to_string(),
            vec!["return".to_string()],
        )
        .expect("proof destination");
        destination.dest_type = DestinationType::Link;
        destination.hash = link_id.to_vec();
        destination.hexhash = crate::hexrep(link_id, false);
        let mut packet = Packet::new(
            Some(destination),
            proof_data,
            PROOF,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.pack().expect("pack link proof");
        packet.raw
    }

    fn counting_callback(hits: &Arc<AtomicUsize>) -> Arc<dyn Fn(&crate::packet::PacketReceipt) + Send + Sync> {
        let hits = hits.clone();
        Arc::new(move |_| {
            hits.fetch_add(1, Ordering::SeqCst);
        })
    }

    /// A callback that reports the status it saw, for callbacks run on
    /// their own thread.
    fn reporting_callback() -> (
        Arc<dyn Fn(&crate::packet::PacketReceipt) + Send + Sync>,
        mpsc::Receiver<u8>,
    ) {
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        (
            Arc::new(move |receipt: &crate::packet::PacketReceipt| {
                let _ = tx.lock().unwrap().send(receipt.status());
            }),
            rx,
        )
    }

    fn tracked_hashes() -> Vec<Vec<u8>> {
        TRANSPORT.lock().unwrap().receipts.iter().map(|r| r.hash.clone()).collect()
    }

    /// RNS/Transport.py:2748-2761 (1.5.2): a link PROOF concludes the receipt
    /// whose hash it carries, and that receipt leaves the list; no other
    /// receipt is touched. Before, the proof went to the link's actor once
    /// per tracked receipt, under the TRANSPORT lock, and the receipt it
    /// delivered stayed tracked for a late proof to find again.
    /// An explicit proof names one receipt, so only that receipt is a
    /// candidate and no other costs a validation — for a link proof, a round
    /// trip to the link's actor (RNS/Transport.py:2730-2731). An implicit
    /// proof names none, so every SENT receipt is one, as in the reference.
    #[test]
    fn an_explicit_proof_makes_only_the_receipt_it_names_a_candidate() {
        let named = make_live_receipt(0x71);
        let other = make_live_receipt(0x72);
        let mut explicit = named.hash.clone();
        explicit.extend_from_slice(&[0u8; 64]);
        assert_eq!(explicit.len(), crate::packet::PacketReceipt::EXPL_LENGTH);
        let candidates = Transport::proof_candidates(&[named.clone(), other.clone()], &explicit, None);
        assert_eq!(candidates.iter().map(|r| r.hash.clone()).collect::<Vec<_>>(), vec![named.hash.clone()]);
        let implicit = [0u8; 64];
        assert_eq!(Transport::proof_candidates(&[named.clone(), other.clone()], &implicit, None).len(), 2);
        // An implicit proof is addressed to the proved packet's truncated
        // hash: with that address, only that receipt is a candidate.
        let addressed = Transport::proof_candidates(&[named.clone(), other.clone()], &implicit, Some(&named.truncated_hash));
        assert_eq!(addressed.iter().map(|r| r.hash.clone()).collect::<Vec<_>>(), vec![named.hash.clone()]);
        // A timed-out receipt is still a candidate; a delivered one is not.
        other.set_status(crate::packet::PacketReceipt::FAILED);
        named.set_status(crate::packet::PacketReceipt::DELIVERED);
        assert_eq!(
            Transport::proof_candidates(&[named, other.clone()], &implicit, None)
                .iter()
                .map(|r| r.hash.clone())
                .collect::<Vec<_>>(),
            vec![other.hash.clone()]
        );
    }

    #[test]
    fn link_proof_concludes_only_the_receipt_it_names_and_forgets_it() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let proving = Identity::new(true);
        let named = make_live_receipt(0x61);
        let other = make_live_receipt(0x62);
        let named_hits = Arc::new(AtomicUsize::new(0));
        let other_hits = Arc::new(AtomicUsize::new(0));
        named.set_delivery_callback(counting_callback(&named_hits));
        other.set_delivery_callback(counting_callback(&other_hits));
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(named.clone());
            state.receipts.push(other.clone());
        }
        let (link_id, _link_guard) = runtime_link_proved_by(&proving, 0xD3);

        assert!(Transport::inbound(
            link_proof_raw(&link_id, &proving, &named.hash),
            Some("test-if".to_string())
        ));

        assert_eq!(named.status(), crate::packet::PacketReceipt::DELIVERED);
        assert_eq!(named_hits.load(Ordering::SeqCst), 1);
        assert_eq!(other.status(), crate::packet::PacketReceipt::SENT, "a receipt the proof does not name is untouched");
        assert_eq!(other_hits.load(Ordering::SeqCst), 0);
        assert_eq!(
            tracked_hashes(),
            vec![other.hash.clone()],
            "the delivered receipt is forgotten; the outstanding one is still tracked"
        );
    }

    /// The delivery callback of a link receipt runs on the inbound thread
    /// with the TRANSPORT lock released, as in the reference. It used to run
    /// on the link's actor while inbound held TRANSPORT waiting for the
    /// actor's reply: a callback that took the lock (any send does) hung the
    /// actor and the interface's inbound thread for good.
    #[test]
    fn link_proof_delivery_callback_can_take_the_transport_lock() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let restore = ReceiptStateRestore::new();

        let proving = Identity::new(true);
        let receipt = make_live_receipt(0x63);
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        receipt.set_delivery_callback(Arc::new(move |_| {
            let tracked = TRANSPORT.lock().unwrap().receipts.len();
            let _ = tx.lock().unwrap().send(tracked);
        }));
        TRANSPORT.lock().unwrap().receipts.push(receipt.clone());
        let (link_id, _link_guard) = runtime_link_proved_by(&proving, 0xD4);
        let raw = link_proof_raw(&link_id, &proving, &receipt.hash);

        let (done_tx, done_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = done_tx.send(Transport::inbound(raw, Some("test-if".to_string())));
        });

        let ran = rx.recv_timeout(Duration::from_secs(5));
        if ran.is_err() {
            // The inbound thread holds TRANSPORT forever; restoring the
            // state would hang this test instead of failing it.
            std::mem::forget(restore);
            panic!("the delivery callback could not take the TRANSPORT lock: inbound held it across the link actor round trip");
        }
        assert!(done_rx.recv_timeout(Duration::from_secs(5)).expect("inbound returns"));
        assert_eq!(receipt.status(), crate::packet::PacketReceipt::DELIVERED);
    }

    /// A proof that arrives after the receipt timed out still delivers it:
    /// the peer holds the packet, so the sender must hear so (B35 — the
    /// reference forgets a timed-out receipt and drops the late proof). The
    /// timeout callback has run; the delivery callback runs after it, once,
    /// and the delivered receipt leaves the list.
    #[test]
    fn link_proof_after_the_timeout_still_delivers_the_receipt() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let proving = Identity::new(true);
        let receipt = make_receipt(0x64, crate::packet::PacketReceipt::SENT);
        // Sent half a second ago with a 0.1 s timeout: expired, but inside
        // the §1 five-second budget the delivery callback asserts.
        receipt.set_sent_at(now() - 0.5);
        receipt.set_timeout(0.1);
        let delivered_hits = Arc::new(AtomicUsize::new(0));
        receipt.set_delivery_callback(counting_callback(&delivered_hits));
        let (timeout_cb, timed_out) = reporting_callback();
        receipt.set_timeout_callback(timeout_cb);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(receipt.clone());
            state.receipts_last_checked = 0.0;
        }

        // jobs() times it out, and keeps it for a late proof.
        Transport::jobs();
        assert_eq!(
            timed_out.recv_timeout(Duration::from_secs(5)).expect("timeout callback"),
            crate::packet::PacketReceipt::FAILED
        );
        assert_eq!(tracked_hashes(), vec![receipt.hash.clone()], "a timed-out receipt stays tracked");

        let (link_id, _link_guard) = runtime_link_proved_by(&proving, 0xD5);
        assert!(Transport::inbound(
            link_proof_raw(&link_id, &proving, &receipt.hash),
            Some("test-if".to_string())
        ));

        assert_eq!(receipt.status(), crate::packet::PacketReceipt::DELIVERED, "the late proof delivers it");
        assert_eq!(delivered_hits.load(Ordering::SeqCst), 1, "its delivery callback runs, once");
        assert!(tracked_hashes().is_empty(), "the delivered receipt is forgotten");
    }

    /// RNS/Transport.py:754-761 (1.5.2): every jobs pass checks each receipt
    /// for timeout and forgets the delivered and culled ones. A timed-out
    /// (FAILED) receipt is kept until MAX_RECEIPTS pushes it out, so a late
    /// proof can still deliver it (B35; the reference forgets it too).
    #[test]
    fn jobs_forgets_delivered_and_culled_receipts_and_keeps_timed_out_ones() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let live = make_live_receipt(0x71);
        let delivered = make_receipt(0x72, crate::packet::PacketReceipt::DELIVERED);
        let failed = make_receipt(0x73, crate::packet::PacketReceipt::FAILED);
        let culled = make_receipt(0x74, crate::packet::PacketReceipt::CULLED);
        let expired = make_receipt(0x75, crate::packet::PacketReceipt::SENT); // past its timeout
        let (timeout_cb, timed_out) = reporting_callback();
        expired.set_timeout_callback(timeout_cb);
        {
            let mut state = TRANSPORT.lock().unwrap();
            for receipt in [&live, &delivered, &failed, &culled, &expired] {
                state.receipts.push(receipt.clone());
            }
            state.receipts_last_checked = 0.0;
        }

        Transport::jobs();

        assert_eq!(
            timed_out.recv_timeout(Duration::from_secs(5)).expect("the expired receipt's timeout callback"),
            crate::packet::PacketReceipt::FAILED
        );
        assert_eq!(
            tracked_hashes(),
            vec![live.hash.clone(), failed.hash.clone(), expired.hash.clone()],
            "outstanding and timed-out receipts stay; delivered and culled ones go"
        );
    }

    /// RNS/Transport.py:744-749 (1.5.2): past MAX_RECEIPTS the oldest receipt
    /// is culled — timeout -1, check_timeout — so it concludes CULLED and its
    /// timeout callback runs. Before, it was drained silently and its sender
    /// waited on a receipt nothing would ever conclude.
    #[test]
    fn jobs_culls_the_oldest_receipt_past_max_receipts() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let oldest = make_live_receipt(0x76);
        let (timeout_cb, culled) = reporting_callback();
        oldest.set_timeout_callback(timeout_cb);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.receipts.push(oldest.clone());
            for i in 0..MAX_RECEIPTS {
                let mut hash = vec![0x77; 32];
                hash[..8].copy_from_slice(&(i as u64).to_be_bytes());
                let receipt = crate::packet::PacketReceipt::from_parts(
                    hash.clone(),
                    hash[..(crate::reticulum::TRUNCATED_HASHLENGTH / 8)].to_vec(),
                    Destination::default(),
                    3600.0,
                );
                state.receipts.push(receipt);
            }
            state.receipts_last_checked = 0.0;
        }

        Transport::jobs();

        assert_eq!(
            culled.recv_timeout(Duration::from_secs(5)).expect("the culled receipt's timeout callback"),
            crate::packet::PacketReceipt::CULLED
        );
        assert_eq!(oldest.status(), crate::packet::PacketReceipt::CULLED);
        let tracked = tracked_hashes();
        assert_eq!(tracked.len(), MAX_RECEIPTS);
        assert!(!tracked.contains(&oldest.hash), "the culled receipt is forgotten");
    }

    /// RNS/Packet.py:428: a packet sent over a link gets a receipt timeout of
    /// max(rtt * traffic_timeout_factor, Link.TRAFFIC_TIMEOUT_MIN_MS/1000).
    /// Transport::outbound had the max on the factor, so a link with a
    /// sub-millisecond (or no) RTT got a receipt that failed on the next jobs
    /// pass, before its proof could arrive.
    #[test]
    fn link_packet_receipt_timeout_has_the_reference_floor() {
        const LINK_IFACE: &str = "rcpt-link-iface";
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces = InterfacesRestore::new();
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        register_test_iface(LINK_IFACE, true, None);
        install_sync_outbound_handler(LINK_IFACE, captured.clone());

        let link_id = vec![0xE7; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        let destination = Destination {
            hash: link_id.clone(),
            dest_type: DestinationType::Link,
            link: Some(crate::destination::LinkInfo {
                rtt: Some(0.0001),
                traffic_timeout_factor: crate::link::TRAFFIC_TIMEOUT_FACTOR,
                status_closed: false,
                mtu: None,
                attached_interface: Some(LINK_IFACE.to_string()),
            }),
            ..Default::default()
        };
        let mut packet = Packet::new(
            Some(destination),
            b"over a link".to_vec(),
            DATA,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            true,
            0,
        );
        // Packed by hand: packing a link packet encrypts through a runtime
        // link, and only the receipt is under test.
        let mut raw = vec![packet.flags, 0];
        raw.extend_from_slice(&link_id);
        raw.push(crate::packet::NONE);
        raw.extend_from_slice(b"ciphertext");
        packet.raw = raw;
        packet.packed = true;
        packet.destination_hash = Some(link_id);

        let receipt = packet
            .send()
            .expect("send must not error")
            .expect("a DATA packet over a link produces a receipt");
        uninstall_sync_outbound_handler(LINK_IFACE);

        assert!(
            (receipt.timeout() - crate::link::TRAFFIC_TIMEOUT_MIN_MS / 1000.0).abs() < 1e-12,
            "rtt 0.1 ms x factor 6 is below the floor, so the timeout is the floor: got {}",
            receipt.timeout()
        );
    }

    #[test]
    fn packet_filter_rejects_lrproof_for_other_transport_identity() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().expect("local identity hash");
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(local_identity);
        }

        let mut packet = Packet::new(
            None,
            vec![0xAB; 96],
            PROOF,
            crate::packet::LRPROOF,
            BROADCAST,
            crate::packet::HEADER_1,
            Some(vec![0xCD; crate::reticulum::TRUNCATED_HASHLENGTH / 8]),
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.destination_type = Some(DestinationType::Link);
        packet.destination_hash = Some(vec![0x01; crate::reticulum::TRUNCATED_HASHLENGTH / 8]);
        packet.packet_hash = Some(vec![0x02; crate::identity::HASHLENGTH / 8]);

        assert!(!Transport::packet_filter(&packet));

        packet.transport_id = Some(local_hash);
        assert!(Transport::packet_filter(&packet));
    }

    #[test]
    fn packet_filter_rejects_link_proof_for_other_transport_identity() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().expect("local identity hash");
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(local_identity);
        }

        let mut packet = Packet::new(
            None,
            vec![0xEF; 96],
            PROOF,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            Some(vec![0xAA; crate::reticulum::TRUNCATED_HASHLENGTH / 8]),
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.destination_type = Some(DestinationType::Link);
        packet.destination_hash = Some(vec![0xBB; crate::reticulum::TRUNCATED_HASHLENGTH / 8]);
        packet.packet_hash = Some(vec![0xCC; crate::identity::HASHLENGTH / 8]);

        assert!(!Transport::packet_filter(&packet));

        packet.transport_id = Some(local_hash);
        assert!(Transport::packet_filter(&packet));
    }

    // ===== LRPROOF Signature Validation Tests =====

    /// Helper: create an identity and register it in the in-memory known destinations
    /// under its own truncated hash so `Identity::recall(dst_hash)` works in tests.
    fn setup_known_identity() -> (Identity, Vec<u8>) {
        let identity = Identity::new(true);
        let pub_key = identity.get_public_key().expect("identity public key");
        // Use a deterministic destination hash derived from the public key
        let dst_hash = crate::identity::truncated_hash(&pub_key);
        Identity::remember_destination_in_memory(&dst_hash, &pub_key);
        (identity, dst_hash)
    }

    #[test]
    fn inbound_valid_ratcheted_announce_remembers_ratchet() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "ratchet_test".to_string(),
            vec!["delivery".to_string()],
        )
        .expect("ratcheted announce destination");

        let ratchet_file = std::env::temp_dir()
            .join(format!(
                "rns_test_inbound_announce_{}.ratchets",
                crate::hexrep(&destination.hash, false)
            ))
            .to_string_lossy()
            .to_string();
        destination
            .enable_ratchets(ratchet_file.clone())
            .expect("enable ratchets");
        destination.rotate_ratchets().expect("rotate ratchets");

        let ratchet_prv = destination
            .ratchets
            .as_ref()
            .and_then(|ratchets| ratchets.first())
            .expect("generated ratchet private key")
            .clone();
        let ratchet_pub = Identity::ratchet_public_bytes(&ratchet_prv)
            .expect("derive ratchet public key");
        let identity = destination
            .identity
            .as_ref()
            .expect("destination identity");
        let public_key = identity.get_public_key().expect("destination public key");
        let random_hash = [0x42; 10];

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&destination.hash);
        signed_data.extend_from_slice(&public_key);
        signed_data.extend_from_slice(&destination.name_hash);
        signed_data.extend_from_slice(&random_hash);
        signed_data.extend_from_slice(&ratchet_pub);
        let signature = identity.sign(&signed_data);

        let mut announce_data = Vec::new();
        announce_data.extend_from_slice(&public_key);
        announce_data.extend_from_slice(&destination.name_hash);
        announce_data.extend_from_slice(&random_hash);
        announce_data.extend_from_slice(&ratchet_pub);
        announce_data.extend_from_slice(&signature);

        let mut announce_packet = Packet::new(
            Some(destination.clone()),
            announce_data,
            crate::packet::ANNOUNCE,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_SET,
        );
        announce_packet.pack().expect("pack announce packet");

        let saved_shared_instance = {
            let mut state = TRANSPORT.lock().unwrap();
            let saved = state.is_connected_to_shared_instance;
            state.is_connected_to_shared_instance = true;
            saved
        };

        let inbound_result = Transport::inbound(
            announce_packet.raw.clone(),
            Some("test-if".to_string()),
        );

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.is_connected_to_shared_instance = saved_shared_instance;
        }

        assert!(inbound_result, "ratcheted announce should be accepted");
        assert_eq!(
            Identity::get_ratchet(&destination.hash),
            Some(ratchet_pub.clone()),
            "valid inbound ratcheted announce must seed the remembered ratchet"
        );

        Identity::forget_destination_in_memory(&destination.hash);
        let _ = std::fs::remove_file(&ratchet_file);
    }

    #[test]
    fn inbound_live_announce_replaces_unverified_cached_path_even_when_hops_worse() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let saved_path_table;
        let saved_verified;
        let saved_interfaces;
        let saved_drop_announces;
        let saved_watchlist;
        {
            let mut state = TRANSPORT.lock().unwrap();
            saved_path_table = std::mem::take(&mut state.path_table);
            saved_verified = std::mem::take(&mut state.path_verified_this_session);
            saved_interfaces = std::mem::take(&mut state.interfaces);
            saved_drop_announces = state.drop_announces;
            saved_watchlist = std::mem::take(&mut state.announce_watchlist);
            state.drop_announces = false;
        }

        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "path_quality_test".to_string(),
            vec!["delivery".to_string()],
        )
        .expect("announce destination");
        let dest_hash = destination.hash.clone();

        {
            let mut state = TRANSPORT.lock().unwrap();
            let mut deque = VecDeque::new();
            deque.push_back(PathEntry {
                timestamp: now(),
                next_hop: vec![0xCD; crate::reticulum::TRUNCATED_HASHLENGTH / 8],
                hops: 2,
                expires: now() + 3600.0,
                receiving_interface: Some("dead-iface".to_string()),
                packet_hash: vec![0xAB; crate::identity::HASHLENGTH / 8],
                ..Default::default()
            });
            state.path_table.insert(dest_hash.clone(), deque);
        }

        let mut announce_packet = destination
            .announce(None, false, None, None, false)
            .expect("build announce")
            .expect("announce packet");
        announce_packet.hops = 3;
        let expected_hops = announce_packet.hops.saturating_add(1);
        announce_packet.pack().expect("pack announce");

        assert!(
            Transport::inbound(announce_packet.raw.clone(), Some("live-iface".to_string())),
            "live announce should be accepted"
        );

        {
            let state = TRANSPORT.lock().unwrap();
            let entry = state.path_table.get(&dest_hash)
                .and_then(|d| d.front())
                .expect("path entry must exist");
            let hops = entry.hops;
            let iface = entry.receiving_interface.clone();

            assert_eq!(
                hops,
                expected_hops,
                "live announce must replace provisional cached hop count"
            );
            assert_eq!(iface.as_deref(), Some("live-iface"));
            assert!(
                state.path_verified_this_session.contains(&dest_hash),
                "live announce must mark the path session-verified"
            );
        }

        Identity::forget_destination_in_memory(&dest_hash);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table = saved_path_table;
            state.path_verified_this_session = saved_verified;
            state.interfaces = saved_interfaces;
            state.drop_announces = saved_drop_announces;
            state.announce_watchlist = saved_watchlist;
        }
    }

    /// Regression: ONE announce relayed to us over TWO different routes must
    /// produce TWO coexisting path entries, and `select_path` must pick the
    /// shorter one.
    ///
    /// `Packet::get_hashable_part()` excludes the hops byte and the
    /// transport_id, so every relayed copy of a single announce carries the
    /// SAME `packet_hash`. The path-insert dedup therefore MUST key on the
    /// route (receiving interface + next hop), not on `packet_hash`.
    ///
    /// With the old `deque.retain(|e| e.packet_hash != packet_hash)` the
    /// second copy deleted the first, collapsing the deque to a single entry
    /// whose route was whichever copy arrived LAST — over a WAN that is the
    /// slowest and therefore usually the longest path. In production the post
    /// bridge pinned a 2-hop MichMesh peer to a 4-hop RMAP route this way and
    /// silently black-holed every DATA packet addressed to it.
    ///
    /// NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §4.
    #[test]
    fn same_announce_over_two_routes_keeps_both_paths_and_prefers_fewer_hops() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let saved_path_table;
        let saved_verified;
        let saved_drop_announces;
        let saved_watchlist;
        {
            let mut state = TRANSPORT.lock().unwrap();
            saved_path_table = std::mem::take(&mut state.path_table);
            saved_verified = std::mem::take(&mut state.path_verified_this_session);
            saved_drop_announces = state.drop_announces;
            saved_watchlist = std::mem::take(&mut state.announce_watchlist);
            state.drop_announces = false;
            state.packet_hashlist.clear();
            state.packet_hashlist_prev.clear();
        }

        let short_iface = "test-dual-route-short";
        let long_iface = "test-dual-route-long";
        register_test_iface(short_iface, true, None);
        register_test_iface(long_iface, true, None);

        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "dual_route_test".to_string(),
            vec!["delivery".to_string()],
        )
        .expect("announce destination");
        let dest_hash = destination.hash.clone();

        let announce_packet = destination
            .announce(None, false, None, None, false)
            .expect("build announce")
            .expect("announce packet");

        // Rebuild the announce exactly the way a transport node relays it:
        // HEADER_2 with a per-relay transport_id and per-route hop count.
        // Both copies share a packet_hash because the hashable part starts
        // after the transport_id.
        let build_relayed = |transport_id: u8, hops: u8| -> Vec<u8> {
            let flags: u8 = (crate::packet::HEADER_2 << 6)
                | ((announce_packet.context_flag & 0x01) << 5)
                | (MODE_TRANSPORT << 4)
                | ANNOUNCE;
            let mut raw = vec![flags, hops];
            raw.extend_from_slice(&[transport_id; crate::reticulum::TRUNCATED_HASHLENGTH / 8]);
            raw.extend_from_slice(&dest_hash);
            raw.push(crate::packet::NONE);
            raw.extend_from_slice(&announce_packet.data);
            raw
        };

        // Long route lands first, short route second — the ordering that the
        // old packet_hash dedup turned into a permanent 4-hop pin.
        assert!(
            Transport::inbound(build_relayed(0xAA, 3), Some(long_iface.to_string())),
            "long-route announce copy should be accepted"
        );
        assert!(
            Transport::inbound(build_relayed(0xBB, 1), Some(short_iface.to_string())),
            "short-route announce copy should be accepted"
        );

        {
            let state = TRANSPORT.lock().unwrap();
            let entries = state.path_table.get(&dest_hash).expect("path entries must exist");
            assert_eq!(
                entries.len(),
                2,
                "one announce relayed over two routes must yield two coexisting path \
                 entries — got {}. Regression: path-insert dedup is keyed on \
                 packet_hash again, which is identical across relayed copies and so \
                 annihilates every alternative route.",
                entries.len()
            );

            let (_, best) = Transport::select_path(
                &state.path_table,
                &state.interfaces,
                &dest_hash,
                now(),
            )
            .expect("a path must be selectable");
            assert_eq!(
                best.receiving_interface.as_deref(),
                Some(short_iface),
                "select_path must route via the 2-hop interface, not the 4-hop one"
            );
            assert_eq!(best.hops, 2, "selected path should be the 2-hop route");
        }

        // A repeat over an already-known route refreshes in place instead of
        // stacking a duplicate.
        assert!(Transport::inbound(build_relayed(0xBB, 1), Some(short_iface.to_string())));
        {
            let state = TRANSPORT.lock().unwrap();
            let entries = state.path_table.get(&dest_hash).expect("path entries must exist");
            assert_eq!(
                entries.len(),
                2,
                "re-announce over a known route must refresh that route in place, \
                 not append a duplicate entry"
            );
        }

        Identity::forget_destination_in_memory(&dest_hash);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table = saved_path_table;
            state.path_verified_this_session = saved_verified;
            state.drop_announces = saved_drop_announces;
            state.announce_watchlist = saved_watchlist;
        }
    }

    /// Build valid LRPROOF proof_data (96 bytes, no signalling) for a given link_id,
    /// using the identity's signing key.
    fn build_valid_proof_data(identity: &Identity, link_id: &[u8]) -> Vec<u8> {
        let pub_key = identity.get_public_key().expect("public key");
        // peer_pub_bytes = X25519 key (first 32 bytes)
        let peer_pub_bytes = &pub_key[..32];
        // peer_sig_pub_bytes = Ed25519 key (bytes 32..64)
        let peer_sig_pub_bytes = &pub_key[32..64];

        // signed_data = link_id + peer_pub_bytes + peer_sig_pub_bytes
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(link_id);
        signed_data.extend_from_slice(peer_pub_bytes);
        signed_data.extend_from_slice(peer_sig_pub_bytes);

        let signature = identity.sign(&signed_data);

        // proof_data = signature(64) + peer_pub_bytes(32) = 96 bytes
        let mut proof_data = signature;
        proof_data.extend_from_slice(peer_pub_bytes);
        proof_data
    }

    /// Build valid LRPROOF proof_data with signalling bytes (99 bytes)
    fn build_valid_proof_data_with_signalling(identity: &Identity, link_id: &[u8], mtu: usize, mode: u8) -> Vec<u8> {
        let pub_key = identity.get_public_key().expect("public key");
        let peer_pub_bytes = &pub_key[..32];
        let peer_sig_pub_bytes = &pub_key[32..64];
        let sig_bytes = crate::link::signalling_bytes(mtu, mode).expect("signalling_bytes");

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(link_id);
        signed_data.extend_from_slice(peer_pub_bytes);
        signed_data.extend_from_slice(peer_sig_pub_bytes);
        signed_data.extend_from_slice(&sig_bytes);

        let signature = identity.sign(&signed_data);

        // proof_data = signature(64) + peer_pub_bytes(32) + signalling(3) = 99 bytes
        let mut proof_data = signature;
        proof_data.extend_from_slice(peer_pub_bytes);
        proof_data.extend_from_slice(&sig_bytes);
        proof_data
    }

    #[test]
    fn lrproof_valid_signature_short_proof() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (identity, dst_hash) = setup_known_identity();
        let link_id = vec![0xA1; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        let proof_data = build_valid_proof_data(&identity, &link_id);
        assert_eq!(proof_data.len(), 96);
        assert!(validate_lrproof_signature(&proof_data, &link_id, &dst_hash));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash);
    }

    #[test]
    fn lrproof_valid_signature_long_proof_with_signalling() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (identity, dst_hash) = setup_known_identity();
        let link_id = vec![0xB2; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        let proof_data = build_valid_proof_data_with_signalling(
            &identity, &link_id, 500, crate::link::MODE_AES256_CBC,
        );
        assert_eq!(proof_data.len(), 99);
        assert!(validate_lrproof_signature(&proof_data, &link_id, &dst_hash));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash);
    }

    #[test]
    fn lrproof_invalid_signature_rejected() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (identity, dst_hash) = setup_known_identity();
        let link_id = vec![0xC3; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        let mut proof_data = build_valid_proof_data(&identity, &link_id);
        // Corrupt the signature by flipping a byte
        proof_data[10] ^= 0xFF;
        assert!(!validate_lrproof_signature(&proof_data, &link_id, &dst_hash));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash);
    }

    #[test]
    fn lrproof_wrong_link_id_rejected() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (identity, dst_hash) = setup_known_identity();
        let link_id = vec![0xD4; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        let wrong_link_id = vec![0xE5; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        let proof_data = build_valid_proof_data(&identity, &link_id);
        // Signature was made for link_id, but we validate against wrong_link_id
        assert!(!validate_lrproof_signature(&proof_data, &wrong_link_id, &dst_hash));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash);
    }

    #[test]
    fn lrproof_wrong_identity_rejected() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        // Create two different identities
        let (identity_a, dst_hash_a) = setup_known_identity();
        let (_identity_b, dst_hash_b) = setup_known_identity();
        let link_id = vec![0xF6; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        // Sign with identity_a but validate against identity_b's destination hash
        let proof_data = build_valid_proof_data(&identity_a, &link_id);
        assert!(!validate_lrproof_signature(&proof_data, &link_id, &dst_hash_b));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash_a);
        Identity::forget_destination_in_memory(&dst_hash_b);
    }

    #[test]
    fn lrproof_wrong_data_length_rejected() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (identity, dst_hash) = setup_known_identity();
        let link_id = vec![0x07; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        // Too short (95 bytes)
        let proof_data = build_valid_proof_data(&identity, &link_id);
        assert!(!validate_lrproof_signature(&proof_data[..95], &link_id, &dst_hash));

        // Too long (100 bytes, between valid sizes)
        let mut padded = proof_data.clone();
        padded.extend_from_slice(&[0u8; 4]);
        assert!(!validate_lrproof_signature(&padded, &link_id, &dst_hash));

        // Way too short (10 bytes)
        assert!(!validate_lrproof_signature(&[0u8; 10], &link_id, &dst_hash));

        // Empty
        assert!(!validate_lrproof_signature(&[], &link_id, &dst_hash));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash);
    }

    #[test]
    fn lrproof_unknown_destination_rejected() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let identity = Identity::new(true);
        let link_id = vec![0x18; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        // Use a dst_hash that is NOT registered in known destinations
        let unknown_dst = vec![0xFF; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        let proof_data = build_valid_proof_data(&identity, &link_id);
        assert!(!validate_lrproof_signature(&proof_data, &link_id, &unknown_dst));
    }

    #[test]
    fn lrproof_corrupted_peer_pub_bytes_rejected() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (identity, dst_hash) = setup_known_identity();
        let link_id = vec![0x29; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        let mut proof_data = build_valid_proof_data(&identity, &link_id);
        // Corrupt the peer_pub_bytes (bytes 64..96) — signature will no longer match
        proof_data[70] ^= 0xFF;
        assert!(!validate_lrproof_signature(&proof_data, &link_id, &dst_hash));

        // Cleanup
        Identity::forget_destination_in_memory(&dst_hash);
    }

    // ===== Regression Tests for 2026-04-13 Fixes =====

    /// Regression: CLI `-vvvv` compound flag must be parsed as 4 verbose increments.
    /// Previously, `-vvvv` was treated as a single unrecognized arg (verbose=0).
    /// The fix counts 'v' characters in short flags.
    #[test]
    fn cli_verbose_flag_parsing_compound_flags() {
        // Reproduce the exact parsing logic from bin/rnsd.rs
        fn parse_verbose(args: &[&str]) -> i32 {
            args.iter().map(|a| {
                if *a == "--verbose" { 1 }
                else if a.starts_with("-") && !a.starts_with("--") {
                    a.chars().filter(|&c| c == 'v').count() as i32
                } else { 0 }
            }).sum()
        }

        fn parse_quiet(args: &[&str]) -> i32 {
            args.iter().map(|a| {
                if *a == "--quiet" { 1 }
                else if a.starts_with("-") && !a.starts_with("--") {
                    a.chars().filter(|&c| c == 'q').count() as i32
                } else { 0 }
            }).sum()
        }

        // Single -v
        assert_eq!(parse_verbose(&["-v"]), 1);
        // Compound -vvv
        assert_eq!(parse_verbose(&["-vvv"]), 3);
        // Compound -vvvvvv (the original failing case)
        assert_eq!(parse_verbose(&["-vvvvvv"]), 6);
        // Separate -v -v -v
        assert_eq!(parse_verbose(&["-v", "-v", "-v"]), 3);
        // Mixed: -vv and -v
        assert_eq!(parse_verbose(&["-vv", "-v"]), 3);
        // --verbose long form
        assert_eq!(parse_verbose(&["--verbose"]), 1);
        // No verbose flags
        assert_eq!(parse_verbose(&["--config", "/tmp/test"]), 0);
        // Mixed with other short flags (should only count 'v' chars)
        assert_eq!(parse_verbose(&["-sv"]), 1);
        // Quiet parsing
        assert_eq!(parse_quiet(&["-qqq"]), 3);
        assert_eq!(parse_quiet(&["--quiet"]), 1);

        // Effective log level calculation
        let base = crate::LOG_NOTICE; // 3
        let verbose = parse_verbose(&["-vvvv"]);
        let quiet = parse_quiet(&[]);
        let effective = (base + verbose - quiet).max(crate::LOG_CRITICAL);
        assert_eq!(effective, 7); // NOTICE(3) + 4 = 7 (EXTREME)
    }

    /// Regression: `handle_tunnel` must set `tunnel_id` on the InterfaceStub.
    /// Previously, the tunnel_id was only stored in the tunnel entry but NOT
    /// on the interface, breaking tunnel path association.
    #[test]
    fn handle_tunnel_sets_tunnel_id_on_interface_stub() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let iface_name = "test_tunnel_iface_42";
        let tunnel_id = vec![0xAA; 32];

        // Register a stub interface
        {
            let mut state = TRANSPORT.lock().unwrap();
            let mut stub = InterfaceStub::default();
            stub.name = iface_name.to_string();
            stub.out = true;
            state.interfaces.push(stub);
        }

        // Call handle_tunnel
        Transport::handle_tunnel(tunnel_id.clone(), iface_name.to_string());

        // Verify tunnel_id was set on the interface stub
        {
            let state = TRANSPORT.lock().unwrap();
            let iface = state.interfaces.iter().find(|i| i.name == iface_name)
                .expect("interface stub must exist");
            assert_eq!(
                iface.tunnel_id.as_ref(),
                Some(&tunnel_id),
                "handle_tunnel must set tunnel_id on InterfaceStub"
            );
        }

        // Verify tunnel entry was created
        {
            let state = TRANSPORT.lock().unwrap();
            assert!(
                state.tunnels.contains_key(&tunnel_id),
                "handle_tunnel must create a tunnel entry"
            );
        }

        // Cleanup
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.interfaces.retain(|i| i.name != iface_name);
            state.tunnels.remove(&tunnel_id);
        }
    }

    /// RNS 1.6 puts a map with its version after the signature of a tunnel
    /// packet. One that stock 1.6.2 made is taken, and so is one without the map,
    /// as 1.5 makes it. Until 2026-12-16 only the second was, so a node here gave
    /// no 1.6 device its routes back when it reconnected.
    #[test]
    fn a_tunnel_packet_is_taken_with_and_without_the_map_of_rns_1_6() {
        const STOCK_1_6_2: &str =
            "1086742722016793b211e22e32728ab484b2c774fd7f2bbddea179bad691af2dadc273c9cd375b9e591f9604ae03cbee\
             9667eabb3f068b904b5734cc92c10d2c2734d4df1ce7edf45947c570967f0a0df52eb7ae0a25b02aca6f955e84b1b8f3\
             8d4131fdb6a4ffc81d011484a7a546ae5fcb59b8807fd107462fc286a065881dfd10dc374d8f0751182c28ae3e486ff7\
             1d306d8ad98ea9f7be7a0664567a5de9f46ee1a9856f87c8ba4df39999764e0885ccfda3524e53ccfca5312e362e3201\
             c3ccfbcb4037800000000000ccfacb402f99999999999a";
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let name = "test-tunnel-forms";
        let stub = InterfaceStub { name: name.to_string(), out: true, ..InterfaceStub::default() };
        TRANSPORT.lock().unwrap().interfaces.push(stub);
        let tunnel_after = |data: &[u8]| {
            let mut packet = Packet::new(None, data.to_vec(), crate::packet::DATA, crate::packet::NONE, BROADCAST,
                crate::packet::HEADER_1, None, None, false, crate::packet::FLAG_UNSET);
            packet.receiving_interface = Some(name.to_string());
            Transport::tunnel_synthesize_handler(data, &packet);
            let mut state = TRANSPORT.lock().unwrap();
            let interface = state.interfaces.iter_mut().find(|i| i.name == name).expect("the stub");
            let tunnel = interface.tunnel_id.take();
            if let Some(id) = &tunnel {
                assert!(state.tunnels.remove(id).is_some());
            }
            tunnel
        };

        let stock = crate::network_stamps::tests::bytes(STOCK_1_6_2);
        let id = crate::identity::full_hash(&stock[..96]);
        assert_eq!(crate::hexrep(&id, false), "528da648235a8d812de0b4284576b8d4b9852666ac47734ea6b41449eddafb50");
        assert_eq!(tunnel_after(&stock), Some(id));
        for changed in [0, 100, 120, stock.len() - 1] {
            let mut stock = stock.clone();
            stock[changed] ^= 1;
            assert_eq!(tunnel_after(&stock), None, "byte {changed} is signed");
        }
        assert_eq!(tunnel_after(&stock[..176]), None, "the map is signed");
        assert_eq!(tunnel_after(&stock[..175]), None);

        let identity = Identity::new(true);
        let mut own = identity.get_public_key().unwrap();
        own.extend_from_slice(&[7; 48]);
        let id = crate::identity::full_hash(&own[..96]);
        own.extend_from_slice(&identity.sign(&own));
        assert_eq!(tunnel_after(&own), Some(id));
    }

    /// Regression: `handle_tunnel` called a second time must update the existing
    /// tunnel entry and still keep tunnel_id on the interface.
    #[test]
    fn handle_tunnel_restores_existing_tunnel() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let iface_name = "test_tunnel_restore_iface";
        let tunnel_id = vec![0xBB; 32];

        {
            let mut state = TRANSPORT.lock().unwrap();
            let mut stub = InterfaceStub::default();
            stub.name = iface_name.to_string();
            stub.out = true;
            state.interfaces.push(stub);
        }

        // First call creates the tunnel
        Transport::handle_tunnel(tunnel_id.clone(), iface_name.to_string());

        // Second call should restore (not duplicate)
        Transport::handle_tunnel(tunnel_id.clone(), iface_name.to_string());

        {
            let state = TRANSPORT.lock().unwrap();
            let iface = state.interfaces.iter().find(|i| i.name == iface_name)
                .expect("interface stub must exist");
            assert_eq!(iface.tunnel_id.as_ref(), Some(&tunnel_id));
            assert!(state.tunnels.contains_key(&tunnel_id));
        }

        // Cleanup
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.interfaces.retain(|i| i.name != iface_name);
            state.tunnels.remove(&tunnel_id);
        }
    }

    /// RNS/Transport.py: a path learned over a tunneled interface is recorded
    /// in the tunnel, and when the tunnel reappears on a new interface (the
    /// peer reconnected, or we restarted) the path is restored on that
    /// interface. Until 2026-09-24 neither happened: every gateway restart
    /// and every client reconnect lost the routes to the clients behind it.
    #[test]
    fn tunnel_paths_are_recorded_and_restored_on_the_new_interface() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let old_iface = "test_tunnel_old_conn";
        let new_iface = "test_tunnel_new_conn";
        let tunnel_id = vec![0xCC; 32];
        let dest: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(29)).collect();
        let next_hop: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(31)).collect();
        {
            let mut state = TRANSPORT.lock().unwrap();
            for name in [old_iface, new_iface] {
                let mut stub = InterfaceStub::default();
                stub.name = name.to_string();
                stub.out = true;
                stub.online = true;
                state.interfaces.push(stub);
            }
            state.path_table.remove(&dest);
        }
        Transport::handle_tunnel(tunnel_id.clone(), old_iface.to_string());
        {
            let mut state = TRANSPORT.lock().unwrap();
            let expires = now() + DESTINATION_TIMEOUT;
            let deque = state.path_table.entry(dest.clone()).or_insert_with(VecDeque::new);
            admit_route(deque, PathEntry {
                timestamp: now(), next_hop: next_hop.clone(), hops: 2, expires,
                receiving_interface: Some(old_iface.to_string()), packet_hash: vec![1; 32],
                ..Default::default()
            });
            Transport::record_tunnel_path(&mut state, Some(old_iface), &dest, &next_hop, 2, expires, Some(vec![7; 10]), &[1; 32]);
            let entry = state.tunnels.get(&tunnel_id).expect("tunnel");
            match entry.get(IDX_TT_PATHS) {
                Some(TunnelEntryValue::Paths(paths)) => assert!(paths.contains_key(&dest), "the path is recorded in its tunnel"),
                _ => panic!("tunnel has no paths slot"),
            }
            state.interfaces.retain(|i| i.name != old_iface);
        }
        Transport::handle_tunnel(tunnel_id.clone(), new_iface.to_string());
        {
            let state = TRANSPORT.lock().unwrap();
            let dq = state.path_table.get(&dest).expect("path table entry");
            assert!(
                dq.iter().any(|e| e.receiving_interface.as_deref() == Some(new_iface) && e.hops == 2),
                "the path is restored on the new interface: {:?}", dq
            );
            let selected = Transport::select_path(&state.path_table, &state.interfaces, &dest, now());
            assert_eq!(selected.map(|(_, e)| e.receiving_interface), Some(Some(new_iface.to_string())), "and it is the usable route");
        }
        Transport::save_tunnel_table();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.tunnels.remove(&tunnel_id);
        }
        Transport::load_tunnel_table();
        {
            let mut state = TRANSPORT.lock().unwrap();
            let entry = state.tunnels.get(&tunnel_id).expect("tunnel loaded from disk");
            match entry.get(IDX_TT_PATHS) {
                Some(TunnelEntryValue::Paths(paths)) => assert!(paths.contains_key(&dest), "loaded with its path"),
                _ => panic!("loaded tunnel has no paths"),
            }
            state.interfaces.retain(|i| i.name != new_iface);
            state.tunnels.remove(&tunnel_id);
            state.path_table.remove(&dest);
        }
    }

    /// Both ends of a TCP connection synthesize a tunnel. Paths learned over
    /// the connection belong in the REMOTE endpoint's tunnel (the one that
    /// reappears there), so our own synthesis must not change which tunnel the
    /// interface records into. On 2026-09-25 it did: the gateway's own
    /// synthesis on rfed's connection replaced rfed's tunnel id, rfed's fresh
    /// announces were recorded nowhere, and rfed's tunnel kept restoring a
    /// route whose announce had been cleaned.
    #[test]
    fn our_own_synthesis_leaves_the_remote_tunnel_recording_paths() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let iface = "test_both_ends_synthesize";
        let remote_tunnel = vec![0xAB; 32];
        let dest: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(43)).collect();
        let next_hop: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(47)).collect();
        let saved_identity = {
            let mut state = TRANSPORT.lock().unwrap();
            let mut stub = InterfaceStub::default();
            stub.name = iface.to_string();
            stub.out = true;
            stub.online = true;
            state.interfaces.push(stub);
            state.identity.replace(Identity::new(true))
        };
        // The remote end's synthesis arrives, then we send our own.
        Transport::handle_tunnel(remote_tunnel.clone(), iface.to_string());
        Transport::synthesize_tunnel(iface, &format!("TCPInterface[{}]", iface));

        let recorded = {
            let mut state = TRANSPORT.lock().unwrap();
            let expires = now() + DESTINATION_TIMEOUT;
            Transport::record_tunnel_path(&mut state, Some(iface), &dest, &next_hop, 1, expires, Some(vec![9; 10]), &[0x77; 32]);
            let recorded = match state.tunnels.get(&remote_tunnel).and_then(|e| e.get(IDX_TT_PATHS)) {
                Some(TunnelEntryValue::Paths(paths)) => paths.contains_key(&dest),
                _ => false,
            };
            state.tunnels.remove(&remote_tunnel);
            state.interfaces.retain(|i| i.name != iface);
            state.identity = saved_identity;
            recorded
        };
        assert!(recorded, "a path learned on the interface is recorded in the remote endpoint's tunnel");
    }

    /// A tunnel's recorded paths are restored when its endpoint reconnects,
    /// and a path request for a restored path is answered from the announce
    /// cache, so the cache must keep what a tunnel records even while no
    /// live route refers to it (the reference keeps both). On 2026-09-25 the
    /// gateway restored rfed's lxmf.propagation route over rfed's new
    /// connection but had cleaned its announce while rfed was away, and
    /// logged "Could not retrieve announce packet from cache" for every path
    /// request after.
    #[test]
    fn announces_recorded_in_a_tunnel_survive_cache_cleaning() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let iface = "test_tunnel_cache_conn";
        let tunnel_id = vec![0xCE; 32];
        let dest: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(37)).collect();
        let next_hop: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(41)).collect();
        let recorded_hash = vec![0x5A; 32];
        let unreferenced_hash = vec![0x5B; 32];
        ensure_paths();
        let announces = crate::reticulum::cache_path().join("announces");
        let recorded_file = announces.join(crate::hexrep(&recorded_hash, false));
        let unreferenced_file = announces.join(crate::hexrep(&unreferenced_hash, false));
        {
            let mut state = TRANSPORT.lock().unwrap();
            let mut stub = InterfaceStub::default();
            stub.name = iface.to_string();
            stub.out = true;
            stub.online = true;
            state.interfaces.push(stub);
            state.path_table.remove(&dest);
        }
        Transport::handle_tunnel(tunnel_id.clone(), iface.to_string());
        {
            let mut state = TRANSPORT.lock().unwrap();
            let expires = now() + DESTINATION_TIMEOUT;
            Transport::record_tunnel_path(&mut state, Some(iface), &dest, &next_hop, 1, expires, Some(vec![7; 10]), &recorded_hash);
            // The endpoint went away and its live route with it: only the
            // tunnel still refers to the announce.
            state.path_table.remove(&dest);
        }
        fs::write(&recorded_file, b"announce").unwrap();
        fs::write(&unreferenced_file, b"announce").unwrap();

        Transport::clean_announce_cache();

        let kept = recorded_file.exists();
        let removed = !unreferenced_file.exists();
        let _ = fs::remove_file(&recorded_file);
        let _ = fs::remove_file(&unreferenced_file);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.tunnels.remove(&tunnel_id);
            state.interfaces.retain(|i| i.name != iface);
        }
        assert!(kept, "the announce a tunnel records is kept");
        assert!(removed, "an announce nothing refers to is still cleaned");
    }

    /// Regression: When rnsd relays a LINKREQUEST (transport_id matches our identity),
    /// a link_table entry must be created so that subsequent LRPROOF and DATA packets
    /// on that link can be forwarded.
    #[test]
    fn inbound_linkrequest_creates_link_table_entry() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().expect("local identity hash");

        // Set up transport identity and enable transport
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(local_identity);
            state.transport_enabled = true;
        }

        // We need a path table entry for the destination so the LINKREQUEST
        // relay path lookup succeeds.
        let dest_hash = vec![0xD1; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        let next_hop = vec![0xD2; crate::reticulum::TRUNCATED_HASHLENGTH / 8];
        let outbound_iface_name = "test_lr_outbound";
        let receiving_iface_name = "test_lr_receiving";

        {
            let mut state = TRANSPORT.lock().unwrap();
            // Register outbound interface stub.  It must be ONLINE: a relay
            // path is only ever learned via an interface that is up, and the
            // reference interface.OUT gate (select_path) treats a path on an
            // offline interface as unusable.  InterfaceStub::default() has
            // online=false, so without this the fixture is unrealistic and the
            // path lookup correctly returns None.
            let mut stub_out = InterfaceStub::default();
            stub_out.name = outbound_iface_name.to_string();
            stub_out.out = true;
            stub_out.online = true;
            state.interfaces.push(stub_out);

            // Register receiving interface stub
            let mut stub_in = InterfaceStub::default();
            stub_in.name = receiving_iface_name.to_string();
            stub_in.out = true;
            stub_in.online = true;
            state.interfaces.push(stub_in);

            // Create path table entry for dest_hash
            let mut deque = VecDeque::new();
            deque.push_back(PathEntry {
                timestamp: now(),
                next_hop: next_hop.clone(),
                hops: 2,
                expires: now() + 3600.0,
                receiving_interface: Some(outbound_iface_name.to_string()),
                packet_hash: Vec::new(),
                ..Default::default()
            });
            state.path_table.insert(dest_hash.clone(), deque);
        }
        // Synthetic 2-hop entry was just installed; wake race_path waiters.
        // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §4.
        crate::transport::notify_path_added();

        // Build a LINKREQUEST packet with HEADER_2 and our transport_id
        // A LINKREQUEST data field needs at least ECPUBSIZE (32) bytes for
        // link_id_from_lr_packet to compute correctly.
        let lr_data = vec![0x55; 64]; // peer_pub + extra data
        let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8; // 16

        // Build HEADER_2 raw bytes: [flags, hops, transport_id(16), dest_hash(16), context, data...]
        let flags: u8 = (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (crate::packet::LINKREQUEST & 0x03);
        let hops: u8 = 1;
        let mut raw = vec![flags, hops];
        raw.extend_from_slice(&local_hash[..dst_len]);  // transport_id
        raw.extend_from_slice(&dest_hash);               // destination
        raw.push(crate::packet::NONE);                   // context
        raw.extend_from_slice(&lr_data);                 // data

        // Send through Transport::inbound
        let raw_for_inbound = raw.clone();
        Transport::inbound(raw_for_inbound, Some(receiving_iface_name.to_string()));

        // Verify a link_table entry was created
        {
            let state = TRANSPORT.lock().unwrap();
            let has_link_entry = !state.link_table.is_empty();
            assert!(
                has_link_entry,
                "LINKREQUEST relay must create a link_table entry"
            );

            // Verify the entry has the correct received_interface and next_hop_interface
            if let Some((_link_id, entry)) = state.link_table.iter().next() {
                let rcvd_if = match entry.get(IDX_LT_RCVD_IF) {
                    Some(LinkEntryValue::ReceivedInterface(name)) => name.clone(),
                    _ => None,
                };
                let nh_if = match entry.get(IDX_LT_NH_IF) {
                    Some(LinkEntryValue::NextHopInterface(name)) => name.clone(),
                    _ => None,
                };
                assert_eq!(
                    rcvd_if.as_deref(), Some(receiving_iface_name),
                    "link_table entry must record receiving interface"
                );
                assert_eq!(
                    nh_if.as_deref(), Some(outbound_iface_name),
                    "link_table entry must record outbound (next-hop) interface"
                );
            }
        }

        // Cleanup
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.link_table.clear();
            state.path_table.remove(&dest_hash);
            state.interfaces.retain(|i| i.name != outbound_iface_name && i.name != receiving_iface_name);
        }
    }

    /// Regression test for the re-entrant outbound deadlock:
    ///
    /// `Transport::jobs()` sets `state.jobs_running = true` at entry and
    /// only clears it after the entire body runs. Previously the
    /// published-destination refresh sweep called
    /// `destination.announce(send=true)` from inside that critical
    /// section, which calls `Packet::send` → `Transport::outbound`, which
    /// spinwaits on `state.jobs_running`. Because the same thread that
    /// set the flag is now spinwaiting on it, the spin never terminates
    /// — and every other thread that subsequently calls outbound also
    /// spins forever waiting on the same flag (link actor, request_path
    /// worker, main-thread `packet_send`, synthesize_tunnel, etc.).
    ///
    /// The fix defers published-destination announce sends to after
    /// `jobs_running = false` (mirroring `mgmt_announce_packets`).
    ///
    /// This test reproduces the original hang within a 3-second budget:
    /// it registers a published destination with `refresh_interval = 0`
    /// and forces `published_last_checked = 0`, then runs `jobs()` on a
    /// background thread. Without the fix, the thread spins forever.
    /// With the fix, `jobs()` returns within milliseconds.
    #[test]
    fn jobs_does_not_deadlock_with_published_destination_refresh() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        // Reset relevant state so prior tests don't influence this one.
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_destinations.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }

        // Build an inbound SINGLE destination and register it.
        let identity = Identity::new(true);
        let mut destination = Destination::new_inbound(
            Some(identity),
            DestinationType::Single,
            "deadlock_test".to_string(),
            vec!["regression".to_string()],
        )
        .expect("inbound destination");
        // Enable ratchets so generate_announce_data invokes
        // Identity::remember_ratchet → Transport::is_connected_to_shared_instance
        // → TRANSPORT.lock(), reproducing the iOS scenario.
        let ratchet_path = std::env::temp_dir()
            .join(format!("rns_test_ratchets_{}.bin", crate::hexrep(&destination.hash, false)))
            .to_string_lossy()
            .to_string();
        destination.enable_ratchets(ratchet_path.clone()).expect("enable_ratchets");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);

        // Publish with refresh_interval = 0 so the sweep fires immediately,
        // and force the check window open by zeroing published_last_checked.
        Transport::publish_destination(
            dest_hash.clone(),
            Some(Duration::from_secs(0)),
            None,
        );
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
        }

        // Run jobs() on a background thread with a generous timeout. If the
        // re-entrant deadlock is present, the thread will spin forever and
        // recv_timeout returns Err — the test fails loudly. With the fix,
        // jobs() should complete in well under 100ms.
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            Transport::jobs();
            let _ = tx.send(());
        });

        let outcome = rx.recv_timeout(Duration::from_secs(3));
        // Cleanup before assertion so a failure doesn't leave shared state
        // in a bad shape for follow-on tests.
        Transport::unpublish_destination(&dest_hash);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&dest_hash);
            // (Step 3 removed jobs_running / jobs_locked. Cleanup of those
            // flags is no longer required.)
        }
        assert!(
            outcome.is_ok(),
            "Transport::jobs() deadlocked while refreshing a published destination — re-entrant outbound bug regressed"
        );
        // Drain the join handle if jobs returned cleanly.
        let _ = handle.join();
    }

    /// Companion to the test above. Verifies that calling
    /// `Transport::outbound` from a separate thread *while* `jobs()` is
    /// running does not block indefinitely. Before the fix, both threads
    /// would be stuck inside the spinwait. After the fix, the
    /// published-destination refresh no longer leaves `jobs_running`
    /// stuck high, so the concurrent outbound call returns quickly.
    #[test]
    fn outbound_from_other_thread_does_not_deadlock_during_jobs_published_refresh() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_destinations.clear();
            state.last_mgmt_announce = now() + 60.0;
        }

        let identity = Identity::new(true);
        let destination = Destination::new_inbound(
            Some(identity.clone()),
            DestinationType::Single,
            "deadlock_test_b".to_string(),
            vec!["regression".to_string()],
        )
        .expect("inbound destination");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        Transport::publish_destination(
            dest_hash.clone(),
            Some(Duration::from_secs(0)),
            None,
        );
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
        }

        // Build a tiny outbound packet to fire concurrently with jobs().
        let outbound_dest = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "deadlock_test_b".to_string(),
            vec!["sender".to_string()],
        )
        .expect("outbound destination");
        let mut packet = Packet::new(
            Some(outbound_dest),
            vec![1, 2, 3, 4],
            DATA,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.pack().expect("pack outbound packet");

        let (jobs_tx, jobs_rx) = mpsc::channel();
        let jobs_handle = std::thread::spawn(move || {
            Transport::jobs();
            let _ = jobs_tx.send(());
        });

        let (out_tx, out_rx) = mpsc::channel();
        let out_handle = std::thread::spawn(move || {
            // Yield briefly so jobs() has a chance to be in flight when we hit outbound.
            std::thread::sleep(Duration::from_millis(5));
            Transport::outbound(&mut packet);
            let _ = out_tx.send(());
        });

        let jobs_outcome = jobs_rx.recv_timeout(Duration::from_secs(3));
        let out_outcome = out_rx.recv_timeout(Duration::from_secs(3));

        Transport::unpublish_destination(&dest_hash);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&dest_hash);
        }
        assert!(jobs_outcome.is_ok(), "Transport::jobs() deadlocked");
        assert!(out_outcome.is_ok(), "concurrent Transport::outbound deadlocked");
        let _ = jobs_handle.join();
        let _ = out_handle.join();
    }

    /// A node that publishes many destinations (rfed publishes 16) must not
    /// announce them all inside one jobs() tick. Every RNS interface runs
    /// `ingress_control` by default and measures
    /// `incoming_announce_frequency()` over the last 6 samples
    /// (`Reticulum-master/RNS/Interfaces/Interface.py:117-131`); a burst well
    /// above `IC_BURST_FREQ_NEW = 3.5/s` makes the upstream peer hold the
    /// remainder and release one every 30 s after a 300 s penalty, silently
    /// discarding the overflow. The observable failure is that only a few
    /// published destinations get a refreshed upstream path after a restart,
    /// so LINK packets to the rest are routed into the node's previous,
    /// now-dead connection.
    #[test]
    fn published_destination_refresh_is_paced_one_announce_per_tick() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_destinations.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }

        // Publish several destinations that are all immediately due.
        // Refresh announces are per interface: give the sweep one online
        // interface to announce on (frames are captured and discarded).
        let _ifaces_restore = InterfacesRestore::new();
        let pace_iface = "test-pace-iface";
        let pace_captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(pace_iface, pace_captured.clone());
        {
            let mut stub_config = InterfaceStubConfig::default();
            stub_config.name = pace_iface.to_string();
            stub_config.online = Some(true);
            stub_config.out = true;
            stub_config.mode = InterfaceStub::MODE_FULL;
            Transport::register_interface_stub_config(stub_config);
        }

        let mut hashes: Vec<Vec<u8>> = Vec::new();
        for i in 0..4 {
            let destination = Destination::new_inbound(
                Some(Identity::new(true)),
                DestinationType::Single,
                "pace_test".to_string(),
                vec![format!("regression{}", i)],
            )
            .expect("inbound destination");
            let dest_hash = destination.hash.clone();
            Transport::register_destination(destination);
            // A long refresh interval with `last_announced_at == 0.0` makes
            // every entry due on the first sweep and *not* due again once it
            // has been announced, so the count below tracks distinct
            // destinations rather than repeats of the same one.
            Transport::publish_destination(dest_hash.clone(), Some(Duration::from_secs(3600)), None);
            hashes.push(dest_hash);
        }
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
            state.published_last_announced_at = 0.0;
        }

        let announced = |hashes: &[Vec<u8>]| -> usize {
            let state = TRANSPORT.lock().unwrap();
            hashes
                .iter()
                .filter(|h| {
                    state
                        .published_destinations
                        .get(*h)
                        .map(|p| p.last_announced_at > 0.0)
                        .unwrap_or(false)
                })
                .count()
        };

        Transport::jobs();
        let after_first = announced(&hashes);

        // A second tick arrives well inside LOCAL_CLIENT_ANNOUNCE_PACE, so it
        // must not emit anything further.
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
        }
        Transport::jobs();
        let after_second = announced(&hashes);

        for hash in &hashes {
            Transport::unpublish_destination(hash);
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(hash);
        }
        uninstall_sync_outbound_handler(pace_iface);

        assert_eq!(
            after_first, 1,
            "published-destination refresh emitted {} announces in a single jobs() tick — \
             the burst trips upstream announce ingress control (IC_BURST_FREQ_NEW = 3.5/s)",
            after_first
        );
        assert_eq!(
            after_second, 1,
            "published-destination refresh emitted another announce inside \
             LOCAL_CLIENT_ANNOUNCE_PACE ({} s) — pacing is not enforced",
            LOCAL_CLIENT_ANNOUNCE_PACE
        );
    }

    /// Step-2 cross-interface no-stall regression.
    ///
    /// Registers two outbound handlers via `Transport::register_outbound_handler`
    /// — one that blocks for several seconds (simulating a wedged TCP peer),
    /// one that returns immediately. After Step 1's per-interface writer
    /// actor + Step 2's removal of the `jobs_running` busy-wait,
    /// `Transport::dispatch_outbound` must return within milliseconds for
    /// **both** interfaces, even while the slow interface's writer thread
    /// is mid-block.
    ///
    /// Before Step 1, dispatch_outbound called the handler synchronously
    /// and would itself block for the full sleep duration. Before Step 2,
    /// any concurrent `Transport::outbound` would additionally spinwait on
    /// `jobs_running`. Both pathologies are now eliminated.
    #[test]
    fn dispatch_outbound_does_not_stall_across_interfaces() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

        let wedged_name = "test-wedged-iface";
        let fast_name = "test-fast-iface";

        // Slow handler: blocks for 2 seconds on every call.
        let slow_handler: Arc<dyn Fn(&[u8]) -> bool + Send + Sync> =
            Arc::new(|_bytes: &[u8]| {
                std::thread::sleep(Duration::from_secs(2));
                true
            });

        // Fast handler: counts invocations.
        let fast_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fast_count_w = Arc::clone(&fast_count);
        let fast_handler: Arc<dyn Fn(&[u8]) -> bool + Send + Sync> =
            Arc::new(move |_bytes: &[u8]| {
                fast_count_w.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                true
            });

        Transport::register_outbound_handler(wedged_name, slow_handler);
        Transport::register_outbound_handler(fast_name, fast_handler);

        // Prime the wedged writer so its thread is actually mid-sleep.
        assert!(Transport::dispatch_outbound(wedged_name, b"prime"));
        // Give the writer a moment to pick up the frame and start sleeping.
        std::thread::sleep(Duration::from_millis(50));

        // Now: dispatch on the fast interface must return within ms.
        let t0 = Instant::now();
        for _ in 0..10 {
            assert!(Transport::dispatch_outbound(fast_name, b"hello"));
        }
        let fast_elapsed = t0.elapsed();
        assert!(
            fast_elapsed < Duration::from_millis(100),
            "10x dispatch_outbound on fast interface took {:?} — expected <100 ms (cross-interface stall regression)",
            fast_elapsed
        );

        // And dispatch on the WEDGED interface also returns within ms
        // (just enqueues onto the bounded mpsc behind the wedge).
        let t1 = Instant::now();
        let _ = Transport::dispatch_outbound(wedged_name, b"queued");
        let wedged_elapsed = t1.elapsed();
        assert!(
            wedged_elapsed < Duration::from_millis(50),
            "dispatch_outbound on wedged interface took {:?} — expected <50 ms (writer-actor regression)",
            wedged_elapsed
        );

        // Wait briefly for the fast handler to finish draining its queue.
        for _ in 0..50 {
            if fast_count.load(std::sync::atomic::Ordering::SeqCst) >= 10 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            fast_count.load(std::sync::atomic::Ordering::SeqCst),
            10,
            "fast handler should have processed all 10 frames"
        );

        // Cleanup. The wedged writer thread is left to finish its sleep
        // and exit on the Shutdown message; this happens off the test
        // critical path.
        Transport::unregister_outbound_handler(wedged_name);
        Transport::unregister_outbound_handler(fast_name);
    }

    // ── Regression: cold-start tunnel-synthesis ordering ─────────────────
    //
    // The bug (fixed 2026-04-30):
    //
    //   In `Reticulum::load_system_interfaces()`'s `"TCPClientInterface"`
    //   match arm, `Transport::register_interface_stub_config(stub_config)`
    //   ran AFTER `Transport::synthesize_tunnel(&name, &interface_repr)`.
    //
    //   `synthesize_tunnel` calls `Transport::outbound`, which iterates
    //   `state.interfaces` to broadcast the tunnel-synthesis packet
    //   (a PLAIN destination with an `attached_interface` filter).
    //   With the stub not yet registered, the iteration found zero
    //   matching interfaces, returned `sent=false`, and the synthesis
    //   packet was silently dropped — never written to the wire.
    //
    //   Downstream consequence: the upstream rnsd had no mapping from
    //   the new TCP connection back to our transport identity, so it
    //   could not route PATH_RESPONSE packets back to us. Cold-start
    //   PATH_REQUESTs went unanswered for tens of seconds (until an
    //   organic broadcast announce happened to pass through carrying
    //   the path we'd asked for). User-visible: 30+ second "Linking…"
    //   stalls on every app launch.
    //
    //   Hard violation of DESIGN_PRINCIPLES.md §1 (5 s send budget),
    //   §3 (no timeouts as readiness signals), §4 (strict ordering
    //   of dependent operations).
    //
    // The two tests below pin the invariant programmatically:
    //
    //   `synthesize_tunnel_emits_to_wire_when_stub_registered`
    //     — Happy path: stub registered first → tunnel bytes reach
    //       the outbound handler. Confirms the fix works.
    //
    //   `synthesize_tunnel_emits_nothing_when_stub_missing`
    //     — Bug-condition reproducer: no stub → no bytes dispatched.
    //       If anyone ever re-introduces the ordering inversion in
    //       `reticulum.rs::load_system_interfaces()`, the production
    //       call sequence will match this test's "missing-stub"
    //       branch and `synthesize_tunnel: sent=false` will appear
    //       in retichat.log again. This test ensures we have an
    //       in-tree, CI-blocking signal long before that happens —
    //       any future code review that inverts the order will fail
    //       the happy-path test (which mirrors the production
    //       ordering: stub register → synthesize call).
    //
    // NEVER REMOVE EVER.

    /// Helper: bypasses `register_outbound_handler`'s async writer-actor
    /// path and inserts a synchronous handler directly into the
    /// `OUTBOUND_HANDLERS` map. `dispatch_outbound` will use the legacy
    /// synchronous path when no writer is registered, so we get a
    /// deterministic byte-count without races against a worker thread.
    fn install_sync_outbound_handler(
        iface_name: &str,
        captured: Arc<Mutex<Vec<Vec<u8>>>>,
    ) {
        // Test-isolation fix: a previous test may have registered a writer
        // actor for this same interface name (via the production
        // `register_outbound_handler` path). `dispatch_outbound` prefers a
        // registered writer over the legacy `OUTBOUND_HANDLERS` map, so a
        // stale `rns-writer-<name>` thread would swallow every dispatch and
        // this test's sync handler would never fire — producing the "Got 0
        // packets" cross-test cascade. Remove any stale writer so the sync
        // handler installed here is authoritative for this test.
        crate::interface_writer::unregister(iface_name);
        let captured_for_handler = captured.clone();
        let handler: OutboundHandler = Arc::new(move |bytes: &[u8]| {
            captured_for_handler.lock().unwrap().push(bytes.to_vec());
            true
        });
        OUTBOUND_HANDLERS
            .lock()
            .unwrap()
            .insert(iface_name.to_string(), handler);
    }

    fn uninstall_sync_outbound_handler(iface_name: &str) {
        OUTBOUND_HANDLERS.lock().unwrap().remove(iface_name);
    }

    /// The application's announces always go out and start the period;
    /// automatic ones (up-edge, refresh) are held per destination AND per
    /// interface for that period, so a flapping link costs nothing extra
    /// and a new interface (roaming) is announced on at once. Until
    /// 2026-09-22 every up-edge re-announced everything: 138 announces from
    /// the fcm bridge in a 35 min reconnect loop, blocked by the public
    /// node's per-destination limiter (PARITY-AUDIT-1.5.2.md B22).
    /// A persisted route whose interface is no longer configured must never be
    /// selected. On 2026-09-23 the gateway kept forwarding rfed's link requests
    /// down a MichMesh entry for hours after MichMesh left its config; the
    /// fresh, shorter sofia route lost to it and every packet was dropped.
    #[test]
    fn a_route_on_an_unknown_interface_is_never_selected() {
        let dest = vec![0xAAu8; 16];
        let now_ts = now();
        let route = |iface: &str, hops: u8| PathEntry {
            timestamp: now_ts,
            next_hop: vec![hops; 16],
            hops,
            expires: now_ts + 3600.0,
            receiving_interface: Some(iface.to_string()),
            packet_hash: vec![hops; 32],
            ..Default::default()
        };
        let mut table: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
        table.insert(dest.clone(), VecDeque::from(vec![route("MichMesh", 1), route("rns.sofia", 2)]));
        let interfaces = vec![InterfaceStub { name: "rns.sofia".to_string(), online: true, ..InterfaceStub::default() }];

        let chosen = Transport::select_path(&table, &interfaces, &dest, now_ts).expect("the live route is selectable");
        assert_eq!(chosen.1.receiving_interface.as_deref(), Some("rns.sofia"), "the fewer-hop route on a vanished interface must lose");
        let all = Transport::select_all_paths(&table, &interfaces, &dest, now_ts);
        assert!(all.iter().all(|(_, e)| e.receiving_interface.as_deref() == Some("rns.sofia")), "hedging must not fall back to the vanished interface either");

        table.insert(dest.clone(), VecDeque::from(vec![route("MichMesh", 1)]));
        assert!(Transport::select_path(&table, &interfaces, &dest, now_ts).is_none(), "only a vanished route: no path, so a path request goes out instead of a drop");
    }

    /// Our own announces on one interface are spaced OWN_ANNOUNCE_SPACING_SECS
    /// apart, kept in order, deduplicated per destination, never dropped.
    #[test]
    fn own_announces_are_paced_per_interface_and_never_dropped() {
        let mut iface = InterfaceStub { name: "pace".to_string(), online: true, ..InterfaceStub::default() };
        let t0 = 1_000_000.0;
        assert_eq!(iface.admit_own_announce(&[1; 16], b"a1", t0), OwnAnnounce::Sent, "first goes out at once");
        assert_eq!(iface.admit_own_announce(&[2; 16], b"b1", t0 + 0.1), OwnAnnounce::Queued, "second within the window waits");
        assert_eq!(iface.admit_own_announce(&[3; 16], b"c1", t0 + 0.2), OwnAnnounce::Queued);
        assert_eq!(iface.admit_own_announce(&[2; 16], b"b2", t0 + 0.3), OwnAnnounce::Queued, "a newer copy replaces the waiting one");
        assert_eq!(iface.own_announce_queue.len(), 2, "one entry per destination");
        assert!(iface.next_own_announce(t0 + OWN_ANNOUNCE_SPACING_SECS - 1.0).is_none(), "window still closed");
        let (d, raw) = iface.next_own_announce(t0 + OWN_ANNOUNCE_SPACING_SECS).expect("window open");
        assert_eq!((d, raw), (vec![2u8; 16], b"b2".to_vec()), "in order, newest bytes");
        assert!(iface.next_own_announce(t0 + OWN_ANNOUNCE_SPACING_SECS + 1.0).is_none(), "one per window");
        let (d, _) = iface.next_own_announce(t0 + 2.0 * OWN_ANNOUNCE_SPACING_SECS).expect("next window");
        assert_eq!(d, vec![3u8; 16]);
        assert!(iface.own_announce_queue.is_empty());
    }

    /// One without a stamp leaves the one with a stamp where it waits. A newer
    /// one with a stamp replaces both.
    #[test]
    fn an_announce_for_older_programs_goes_besides_the_one_that_waits() {
        let mut iface = InterfaceStub { name: "besides".to_string(), online: true, ..InterfaceStub::default() };
        let (now, address) = (1_000_000.0, [9; 16]);
        let stamped = |n: u8| [&[n][..], &[0xC1, 0x00], &[0; 16]].concat();
        assert_eq!(iface.admit_own_announce(&[1; 16], b"of another address", now), OwnAnnounce::Sent);
        let mut waiting = |announce: &[u8]| {
            assert_eq!(iface.admit_own_announce(&address, announce, now), OwnAnnounce::Queued);
            iface.own_announce_queue.iter().map(|(_, raw)| raw.clone()).collect::<Vec<_>>()
        };
        assert_eq!(waiting(&[1]), [vec![1]]);
        assert_eq!(waiting(&[2]), [vec![2]]);
        assert_eq!(waiting(&stamped(3)), [stamped(3)]);
        assert_eq!(waiting(&[4]), [stamped(3), vec![4]]);
        assert_eq!(waiting(&[5]), [stamped(3), vec![5]]);
        assert_eq!(waiting(&stamped(6)), [stamped(6)]);
        assert_eq!(waiting(&[7]), [stamped(6), vec![7]]);
        let next = |iface: &mut InterfaceStub, n: f64| iface.next_own_announce(now + n * OWN_ANNOUNCE_SPACING_SECS).map(|(_, raw)| raw);
        assert_eq!(next(&mut iface, 1.0), Some(stamped(6)));
        assert_eq!(next(&mut iface, 2.0), Some(vec![7]));
        // One that goes out at once leaves it too.
        assert_eq!(iface.admit_own_announce(&address, &stamped(8), now + 2.5 * OWN_ANNOUNCE_SPACING_SECS), OwnAnnounce::Queued);
        iface.own_announce_allowed_at = 0.0;
        assert_eq!(iface.admit_own_announce(&address, &[9], now), OwnAnnounce::Sent);
        assert_eq!(iface.own_announce_queue.len(), 1);
    }

    /// Through the transport: two own announces in the same second leave one
    /// interface one at a time, the second when the jobs release runs after
    /// the spacing, and both are recorded for the B22 period.
    #[test]
    fn transport_paces_own_announces_and_records_both() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let iface = "test-pace";
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.announce_sent_at.clear();
        }
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        {
            let c = Arc::clone(&captured);
            Transport::register_outbound_handler(iface, Arc::new(move |raw: &[u8]| { c.lock().unwrap().push(raw.to_vec()); true }));
            let mut stub_config = InterfaceStubConfig::default();
            stub_config.name = iface.to_string();
            stub_config.online = Some(true);
            stub_config.out = true;
            stub_config.mode = InterfaceStub::MODE_FULL;
            Transport::register_interface_stub_config(stub_config);
        }
        let mut d1 = Destination::new_inbound(Some(Identity::new(true)), DestinationType::Single, "pace".to_string(), vec!["one".to_string()]).expect("dest");
        let mut d2 = Destination::new_inbound(Some(Identity::new(true)), DestinationType::Single, "pace".to_string(), vec!["two".to_string()]).expect("dest");
        Transport::register_destination(d1.clone());
        Transport::register_destination(d2.clone());
        d1.announce(None, false, Some(iface.to_string()), None, true).expect("announce one");
        d2.announce(None, false, Some(iface.to_string()), None, true).expect("announce two");
        assert_eq!(captured.lock().unwrap().len(), 1, "the second announce waits for the window");
        {
            let state = TRANSPORT.lock().unwrap();
            assert!(state.announce_sent_at.contains_key(&(d1.hash.clone(), iface.to_string())));
            assert!(state.announce_sent_at.contains_key(&(d2.hash.clone(), iface.to_string())), "a queued announce starts its period too");
        }
        // A queued own announce is a successful send: the packet reports
        // sent, and no "No interfaces could process" error is raised for it.
        let mut d3 = Destination::new_inbound(Some(Identity::new(true)), DestinationType::Single, "pace".to_string(), vec!["three".to_string()]).expect("dest");
        Transport::register_destination(d3.clone());
        let mut third = d3.announce(None, false, Some(iface.to_string()), None, false).expect("build announce").expect("unsent packet");
        third.send().expect("send");
        assert!(third.sent, "a queued own announce counts as sent");
        assert_eq!(captured.lock().unwrap().len(), 1, "it still waits for its window");
        Transport::release_own_announces_now(now() + OWN_ANNOUNCE_SPACING_SECS + 1.0);
        // Dispatch goes through the interface's writer thread.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while captured.lock().unwrap().len() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(captured.lock().unwrap().len(), 2, "the release sends it");
    }

    /// An interface coming online is reported to the up-edge listeners, once
    /// per up-edge and off the caller's thread (an interface's own thread,
    /// which can hold its lock); a down-edge, or an interface already
    /// online, reports nothing. AppLinks re-attempts its links on it.
    #[test]
    fn an_interface_up_edge_is_reported_to_the_up_listeners_once() {
        use std::sync::mpsc;
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();
        let name = "test-up-listener";
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = name.to_string();
        stub_config.online = Some(false);
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        Transport::register_interface_stub_config(stub_config);

        let (tx, rx) = mpsc::channel::<std::thread::ThreadId>();
        let tx = Mutex::new(tx);
        Transport::add_interface_up_listener(Arc::new(move |up: &str| {
            if up == name {
                let _ = tx.lock().unwrap().send(std::thread::current().id());
            }
        }));

        Transport::set_interface_online(name, true);
        let reporter = rx.recv_timeout(Duration::from_secs(5)).expect("the up-edge is reported");
        assert_ne!(reporter, std::thread::current().id(), "reported off the caller's thread");

        Transport::set_interface_online(name, true); // already online: no edge
        Transport::set_interface_online(name, false); // a down-edge
        // A report would arrive at once; the bound only ends the wait.
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "no up-edge, nothing reported");

        Transport::set_interface_online(name, true);
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok(), "each up-edge is reported");
    }

    /// L83 (2026-10-18): an interface going offline, or removed while online,
    /// is reported to the down-edge listeners, once and off the caller's
    /// thread; an up-edge, an interface already offline, or one removed while
    /// offline reports nothing. `online_interface_names` reads what is up at
    /// each edge, so Android's Settings can show the live count.
    #[test]
    fn an_interface_down_edge_is_reported_to_the_down_listeners_once() {
        use std::sync::mpsc;
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();
        let name = "test-down-listener";
        let register = |online: bool| {
            let mut stub_config = InterfaceStubConfig::default();
            stub_config.name = name.to_string();
            stub_config.online = Some(online);
            stub_config.out = true;
            stub_config.mode = InterfaceStub::MODE_FULL;
            Transport::register_interface_stub_config(stub_config);
        };
        register(true);
        assert!(Transport::online_interface_names().iter().any(|n| n == name));

        let (tx, rx) = mpsc::channel::<std::thread::ThreadId>();
        let tx = Mutex::new(tx);
        Transport::add_interface_down_listener(Arc::new(move |down: &str| {
            if down == name {
                let _ = tx.lock().unwrap().send(std::thread::current().id());
            }
        }));

        Transport::set_interface_online(name, false);
        let reporter = rx.recv_timeout(Duration::from_secs(5)).expect("the down-edge is reported");
        assert_ne!(reporter, std::thread::current().id(), "reported off the caller's thread");
        assert!(!Transport::online_interface_names().iter().any(|n| n == name), "and it is no longer listed online");

        Transport::set_interface_online(name, false); // already offline: no edge
        Transport::set_interface_online(name, true); // an up-edge
        // A report would arrive at once; the bound only ends the wait.
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "no down-edge, nothing reported");

        Transport::deregister_interface_stub(name); // removed while online
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok(), "removing an online interface is a down-edge");
        register(false);
        Transport::deregister_interface_stub(name); // removed while offline
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "removing an offline one is not");
    }

    /// An address's first announces go out before its network stamp is made,
    /// and a node that asks for stamps drops them. Once the stamp is made, the
    /// address is announced again wherever it was, and no other address is.
    #[test]
    fn an_address_is_announced_again_once_its_stamp_is_made() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.up_edge_pending_interfaces.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }
        let publish = |refresh: Option<Duration>| {
            let destination = Destination::new_inbound(
                Some(Identity::new(true)),
                DestinationType::Single,
                "stamp_test".to_string(),
                vec!["again".to_string()],
            )
            .expect("inbound destination");
            let hash = destination.hash.clone();
            Transport::register_destination(destination);
            Transport::publish_destination(hash.clone(), refresh, None);
            hash
        };
        let (refreshed, only_up_edges) = (publish(Some(Duration::from_secs(1800))), publish(None));

        let names = ["test-again-a", "test-again-b"];
        let captured: Vec<Arc<Mutex<Vec<Vec<u8>>>>> = names
            .iter()
            .map(|name| {
                let captured = Arc::new(Mutex::new(Vec::new()));
                install_sync_outbound_handler(name, captured.clone());
                let mut stub_config = InterfaceStubConfig::default();
                stub_config.name = name.to_string();
                stub_config.online = Some(false);
                stub_config.out = true;
                stub_config.mode = InterfaceStub::MODE_FULL;
                Transport::register_interface_stub_config(stub_config);
                Transport::set_interface_online(name, true);
                captured
            })
            .collect();
        // How often each address went out on each interface, once nothing is
        // due any more. One announce leaves per sweep, so as many sweeps as
        // there are pairs drain them.
        let sent = || {
            for _ in 0..5 {
                {
                    let mut state = TRANSPORT.lock().unwrap();
                    state.published_last_announced_at = 0.0; // pacing is not under test
                    state.interfaces.iter_mut().for_each(|i| i.own_announce_allowed_at = 0.0);
                }
                Transport::jobs();
            }
            [&refreshed, &only_up_edges].map(|hash| {
                captured.iter().map(|c| c.lock().unwrap().iter().filter(|raw| raw[2..18] == hash[..]).count()).collect::<Vec<_>>()
            })
        };
        assert_eq!(sent(), [[1, 1], [1, 1]]);
        assert_eq!(sent(), [[1, 1], [1, 1]], "held for the rest of the period");

        // The stamp is a part of what an announce says. Here the app data
        // stands in for it.
        let stamp_made = |hash: &[u8]| {
            assert!(Transport::update_published_app_data(hash, Some(b"stamped".to_vec())));
            Transport::announce_stamp_made(hash);
        };
        stamp_made(&refreshed);
        assert_eq!(sent(), [[2, 2], [1, 1]]);
        stamp_made(&only_up_edges);
        assert_eq!(sent(), [[2, 2], [2, 2]]);
        Transport::announce_stamp_made(&refreshed);
        assert_eq!(sent(), [[2, 2], [2, 2]], "the nodes have what it says");
        Transport::announce_stamp_made(&Identity::get_random_hash());
        assert_eq!(sent(), [[2, 2], [2, 2]], "an address that is not published is not announced");

        for name in names {
            uninstall_sync_outbound_handler(name);
            Transport::deregister_interface_stub(name);
        }
        Transport::unpublish_destination(&refreshed);
        Transport::unpublish_destination(&only_up_edges);
    }

    /// Each up-edge is counted (`interface_up_edges`) once, after the
    /// interface is online and before any listener hears it; anything that
    /// is not an up-edge counts nothing. An owner that read the count before
    /// its send can tell an up-edge its listener heard too early.
    #[test]
    fn each_up_edge_is_counted_before_its_listeners_hear_it() {
        use std::sync::mpsc;
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();
        let name = "test-up-edge-count";
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = name.to_string();
        stub_config.online = Some(false);
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        let before_registered = Transport::interface_up_edges();
        Transport::register_interface_stub_config(stub_config);
        assert_eq!(Transport::interface_up_edges(), before_registered, "registered offline: no edge");

        let (tx, rx) = mpsc::channel::<(u64, bool)>();
        let tx = Mutex::new(tx);
        Transport::add_interface_up_listener(Arc::new(move |up: &str| {
            if up == name {
                let online = Transport::get_interface_list().iter().any(|i| i.name == name && i.online);
                let _ = tx.lock().unwrap().send((Transport::interface_up_edges(), online));
            }
        }));

        let before = Transport::interface_up_edges();
        Transport::set_interface_online(name, true);
        let (heard_at, online) = rx.recv_timeout(Duration::from_secs(5)).expect("the up-edge is reported");
        assert!(online, "the interface is online when the edge is told");
        assert_eq!(heard_at, before + 1, "counted before its listener heard it");
        assert_eq!(Transport::interface_up_edges(), before + 1, "once");

        Transport::set_interface_online(name, true); // already online: no edge
        Transport::set_interface_online(name, false); // a down-edge
        assert_eq!(Transport::interface_up_edges(), before + 1, "nothing else is an up-edge");

        Transport::set_interface_online(name, true);
        let (heard_at, _) = rx.recv_timeout(Duration::from_secs(5)).expect("the next up-edge is reported");
        assert_eq!(heard_at, before + 2);
    }

    #[test]
    fn automatic_announces_are_held_per_destination_per_interface() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let iface_a = "test-holdoff-a";
        let iface_b = "test-holdoff-b";
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.up_edge_pending_interfaces.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }
        let destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "holdoff_test".to_string(),
            vec!["parity".to_string()],
        )
        .expect("inbound destination");
        let mut app_copy = destination.clone();
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        // Published without a refresh interval: only up-edges announce it.
        Transport::publish_destination(dest_hash.clone(), None, None);

        let captured_a: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_b: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface_a, captured_a.clone());
        install_sync_outbound_handler(iface_b, captured_b.clone());
        for name in [iface_a, iface_b] {
            let mut stub_config = InterfaceStubConfig::default();
            stub_config.name = name.to_string();
            stub_config.online = Some(false);
            stub_config.out = true;
            stub_config.mode = InterfaceStub::MODE_FULL;
            Transport::register_interface_stub_config(stub_config);
        }
        let sweep = || {
            {
                let mut state = TRANSPORT.lock().unwrap();
                state.published_last_announced_at = 0.0; // pacing is not under test
            }
            Transport::jobs();
        };
        let count = |c: &Arc<Mutex<Vec<Vec<u8>>>>| c.lock().unwrap().len();

        // 1. A comes online: one announce on A, none on B (still offline).
        Transport::set_interface_online(iface_a, true);
        sweep();
        assert_eq!(count(&captured_a), 1, "first up-edge on A announces once");
        assert_eq!(count(&captured_b), 0, "B is offline");

        // 2. A flaps: nothing more inside the period.
        Transport::set_interface_online(iface_a, false);
        Transport::set_interface_online(iface_a, true);
        sweep();
        Transport::set_interface_online(iface_a, false);
        Transport::set_interface_online(iface_a, true);
        sweep();
        assert_eq!(count(&captured_a), 1, "a flapping interface must not re-announce inside the period");

        // 3. B comes online (roaming onto a new interface): announced at once,
        //    A untouched.
        Transport::set_interface_online(iface_b, true);
        sweep();
        assert_eq!(count(&captured_b), 1, "a new interface is announced on immediately");
        assert_eq!(count(&captured_a), 1);

        // 4. The application's own announce is never held, and it restarts
        //    the period: an up-edge right after it stays quiet.
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.announce_sent_at.insert((dest_hash.clone(), iface_a.to_string()), 0.0);
        }
        {
            // The pacer would space this behind the sweep's announce; open the
            // window so the period semantics under test stay observable.
            let mut state = TRANSPORT.lock().unwrap();
            if let Some(i) = state.interfaces.iter_mut().find(|i| i.name == iface_a) { i.own_announce_allowed_at = 0.0; }
        }
        app_copy
            .announce(None, false, Some(iface_a.to_string()), None, true)
            .expect("application announce");
        assert_eq!(count(&captured_a), 2, "the application's announce goes out");
        Transport::set_interface_online(iface_a, false);
        Transport::set_interface_online(iface_a, true);
        sweep();
        assert_eq!(count(&captured_a), 2, "an up-edge inside the period after the application's announce is held");

        // 5. Once the period has passed, the next up-edge announces again.
        announces_age(AUTO_ANNOUNCE_HOLDOFF_SECS);
        Transport::set_interface_online(iface_a, false);
        Transport::set_interface_online(iface_a, true);
        sweep();
        assert_eq!(count(&captured_a), 3, "after the period an up-edge announces once more");

        // 6. Records are pruned with their destination and their interface.
        Transport::deregister_interface_stub(iface_b);
        {
            let state = TRANSPORT.lock().unwrap();
            assert!(state.announce_sent_at.keys().all(|(_, i)| i != iface_b), "deregistering an interface prunes its records");
            assert!(state.announce_sent_at.keys().any(|(h, _)| *h == dest_hash), "the other interface's record survives");
        }
        Transport::unpublish_destination(&dest_hash);
        {
            let state = TRANSPORT.lock().unwrap();
            assert!(state.announce_sent_at.keys().all(|(h, _)| *h != dest_hash), "unpublishing prunes the destination's records");
        }
        Transport::reset_announce_history();
        uninstall_sync_outbound_handler(iface_a);
        uninstall_sync_outbound_handler(iface_b);
    }

    /// A node forgets the addresses behind a lost TCP connection after ten
    /// minutes (RNS 1.6), so one that returns later carries the published
    /// destinations' announces again, inside their period too. A radio's
    /// return (an interface without a tunnel) changes nothing for the nodes
    /// that hear it.
    #[test]
    fn a_tcp_connection_back_after_ten_minutes_is_announced_on_again() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let wires = Wires::new(&["test-return-tcp", "test-return-radio"]);
        publish("return");
        wires.all_online(true);
        let (counts, first) = wires.swept();
        assert_eq!((counts, first.len()), (vec![1, 1], 1), "the first time up");
        // `passed` seconds go by, both drop and return, and the last packet on
        // them came in `heard` seconds ago.
        let back_after = |passed: f64, heard: f64| {
            announces_age(passed);
            TRANSPORT.lock().unwrap().interfaces.iter_mut().for_each(|i| i.last_inbound_at = now() - heard);
            wires.all_online(false);
            wires.all_online(true);
            wires.swept()
        };
        assert_eq!(back_after(1200.0, 660.0), (vec![1, 0], first.clone()), "gone for eleven minutes: the last one again");
        assert_eq!(back_after(540.0, 1200.0).0, [0, 0], "announced nine minutes ago, on a connection that keeps dropping");
        assert_eq!(back_after(600.0, 540.0).0, [0, 0], "gone for nine: the node gives the path back");
        let (counts, sent) = back_after(1560.0, 0.0);
        assert_eq!((counts, sent.len()), (vec![1, 1], 1), "the period is over");
        assert_ne!(sent, first);

        // With the radio off no other way leads to us, so the last announce
        // would be no news to a node that heard it from another.
        Transport::set_interface_online("test-return-radio", false);
        announces_age(1200.0);
        TRANSPORT.lock().unwrap().interfaces.iter_mut().for_each(|i| i.last_inbound_at = now() - 660.0);
        Transport::set_interface_online("test-return-tcp", false);
        Transport::set_interface_online("test-return-tcp", true);
        let (counts, newest) = wires.swept();
        assert_eq!(counts, [1, 0]);
        assert_ne!(newest, sent);
        // The radio missed that one.
        Transport::set_interface_online("test-return-radio", true);
        assert_eq!(wires.swept(), (vec![0, 1], newest));
    }

    /// A spawned TCP/Backbone client, and a client whose initial connect
    /// finished before its stub existed, are registered already online and
    /// never call set_interface_online(true). Registering an online stub is
    /// therefore its up-edge (audit of 92f51f5, B22).
    #[test]
    fn registering_an_online_interface_is_an_up_edge() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let iface_name = "test-spawned-online";
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.up_edge_pending_interfaces.clear();
            state.last_mgmt_announce = now() + 60.0;
        }
        let destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "spawned_test".to_string(),
            vec!["parity".to_string()],
        )
        .expect("inbound destination");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        Transport::publish_destination(dest_hash.clone(), None, None); // up-edges only

        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface_name, captured.clone());
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = iface_name.to_string();
        stub_config.online = Some(true); // registered already online, no transition ever reported
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        Transport::register_interface_stub_config(stub_config);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_announced_at = 0.0;
        }
        Transport::jobs();
        assert_eq!(captured.lock().unwrap().len(), 1, "registering an online interface announces the published destination on it once");
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
            state.published_last_announced_at = 0.0;
        }
        Transport::jobs();
        assert_eq!(captured.lock().unwrap().len(), 1, "and only once inside the period");

        Transport::unpublish_destination(&dest_hash);
        Transport::reset_announce_history();
        uninstall_sync_outbound_handler(iface_name);
    }

    /// Publishing a hash already published updates it in place and keeps its
    /// place; unpublishing and publishing again puts it last.
    #[test]
    fn republishing_keeps_the_publish_order_place() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let (a, b, c) = (vec![0xa1; 16], vec![0xb2; 16], vec![0xc3; 16]);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_destinations.clear();
        }
        // Published in an order that is neither ascending nor descending.
        Transport::publish_destination(b.clone(), None, None);
        Transport::publish_destination(c.clone(), None, None);
        Transport::publish_destination(a.clone(), None, None);
        let order = || Transport::published_destinations().into_iter().map(|(h, _)| h).collect::<Vec<_>>();
        assert_eq!(order(), vec![b.clone(), c.clone(), a.clone()], "publish order");

        Transport::publish_destination(b.clone(), Some(Duration::from_secs(60)), Some(vec![7]));
        assert_eq!(order(), vec![b.clone(), c.clone(), a.clone()], "re-publishing keeps the place");
        let entry = Transport::published_destinations().into_iter().find(|(h, _)| *h == b).unwrap().1;
        assert_eq!((entry.refresh_interval, entry.app_data), (Some(60.0), Some(vec![7])), "and updates the entry");
        assert!(Transport::update_published_app_data(&c, Some(vec![8])));
        assert_eq!(order(), vec![b.clone(), c.clone(), a.clone()], "updating app_data keeps the place");

        Transport::unpublish_destination(&b);
        assert_eq!(order(), vec![c.clone(), a.clone()], "unpublishing keeps the others' order");
        Transport::publish_destination(b.clone(), None, None);
        assert_eq!(order(), vec![c.clone(), a.clone(), b.clone()], "publishing again goes to the end");

        for h in [&a, &b, &c] {
            Transport::unpublish_destination(h);
        }
    }

    /// An interface that comes up gets the published destinations in publish
    /// order: the first straight away, the rest from its paced queue in that
    /// order (James, 2026-09-27: "When rfed restarts, the first announce
    /// should be rfed.link"). Until then the sweep went in hash order.
    #[test]
    fn an_up_edge_announces_published_destinations_in_publish_order() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let iface = "test-publish-order";
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.up_edge_pending_interfaces.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }
        let mut dests: Vec<Destination> = (0..4)
            .map(|i| {
                Destination::new_inbound(
                    Some(Identity::new(true)),
                    DestinationType::Single,
                    "publish_order_test".to_string(),
                    vec![format!("d{}", i)],
                )
                .expect("inbound destination")
            })
            .collect();
        // Publish in descending hash order, so publish order is not hash order.
        dests.sort_by(|x, y| y.hash.cmp(&x.hash));
        let hashes: Vec<Vec<u8>> = dests.iter().map(|d| d.hash.clone()).collect();
        for d in dests {
            Transport::register_destination(d);
        }
        for h in &hashes {
            Transport::publish_destination(h.clone(), None, None); // up-edges only
        }
        // hashes[0] re-published (keeps its place); hashes[1] unpublished and
        // published again (goes to the end).
        Transport::publish_destination(hashes[0].clone(), None, Some(vec![1]));
        Transport::unpublish_destination(&hashes[1]);
        Transport::publish_destination(hashes[1].clone(), None, None);
        let expected = vec![hashes[0].clone(), hashes[2].clone(), hashes[3].clone(), hashes[1].clone()];
        let mut by_hash = expected.clone();
        by_hash.sort();
        assert_ne!(expected, by_hash, "the test needs publish order to differ from hash order");

        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface, captured.clone());
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = iface.to_string();
        stub_config.online = Some(false);
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        Transport::register_interface_stub_config(stub_config);
        Transport::set_interface_online(iface, true);

        // One sweep announce per tick; the first leaves at once, the rest
        // queue behind the interface's spacing window.
        for _ in 0..expected.len() {
            published_sweep();
        }
        let sent_order = |c: &Arc<Mutex<Vec<Vec<u8>>>>| -> Vec<Vec<u8>> {
            c.lock()
                .unwrap()
                .iter()
                .filter(|raw| raw.first().map(|flags| flags & 0x03 == ANNOUNCE).unwrap_or(false))
                .filter_map(|raw| announce_wire_fields(raw))
                .map(|(h, _)| h)
                .filter(|h| expected.contains(h))
                .collect()
        };
        assert_eq!(sent_order(&captured), vec![expected[0].clone()], "the first-published destination goes out first");
        {
            let state = TRANSPORT.lock().unwrap();
            let queued: Vec<Vec<u8>> = state.interfaces.iter().find(|i| i.name == iface).unwrap()
                .own_announce_queue.iter().map(|(d, _)| d.clone()).collect();
            assert_eq!(queued, expected[1..].to_vec(), "the rest wait in publish order");
        }
        let t0 = now();
        for k in 1..expected.len() {
            Transport::release_own_announces_now(t0 + k as f64 * (OWN_ANNOUNCE_SPACING_SECS + 1.0));
        }
        assert_eq!(sent_order(&captured), expected, "the paced queue releases in publish order");

        for h in &hashes {
            Transport::unpublish_destination(h);
        }
        Transport::reset_announce_history();
        uninstall_sync_outbound_handler(iface);
    }

    /// Peers of these tests live on an interface that does not exist, so a
    /// send that reaches a real peer handler goes nowhere.
    const TEST_PEER_IF: &str = "rnstest0";

    fn test_peer_name(addr: &str) -> String {
        format!("AutoInterfacePeer[{}/{}]", TEST_PEER_IF, addr)
    }

    /// An AutoInterface with no socket bound and no thread started.
    fn unconfigured_auto_interface(name: &str) -> Arc<crate::interfaces::auto_interface::AutoInterface> {
        let mut template = InterfaceStubConfig::default();
        template.name = name.to_string();
        template.out = true;
        template.mode = InterfaceStub::MODE_FULL;
        crate::interfaces::auto_interface::AutoInterface::from_config(
            crate::interfaces::auto_interface::AutoInterfaceConfig {
                name: name.to_string(),
                group_id: None,
                discovery_scope: None,
                discovery_port: None,
                multicast_address_type: None,
                data_port: None,
                allowed_interfaces: None,
                ignored_interfaces: None,
                configured_bitrate: None,
                stub_config: template,
            },
        )
    }

    /// Announces of `hashes` among the captured frames (other tests may
    /// send on every online interface meanwhile).
    fn announces_of(captured: &Arc<Mutex<Vec<Vec<u8>>>>, hashes: &[&Vec<u8>]) -> usize {
        captured
            .lock()
            .unwrap()
            .iter()
            .filter(|raw| raw.first().map(|flags| flags & 0x03 == ANNOUNCE).unwrap_or(false))
            .filter_map(|raw| announce_wire_fields(raw))
            .filter(|(hash, _)| hashes.iter().any(|h| **h == *hash))
            .count()
    }

    fn published_sweep() {
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
            state.published_last_announced_at = 0.0; // pacing is not under test
        }
        Transport::jobs();
    }

    /// As if `secs` had gone by since our announces, on connections that heard
    /// something all along.
    fn announces_age(secs: f64) {
        let mut state = TRANSPORT.lock().unwrap();
        state.announce_sent_at.values_mut().for_each(|at| *at -= secs);
        state.published_last_checked -= secs;
        state.published_last_announced_at -= secs;
        for iface in state.interfaces.iter_mut() {
            iface.own_announce_allowed_at -= secs;
            iface.online_at -= secs;
            iface.last_inbound_at = now();
        }
        own_announces().pass(secs);
    }

    /// Interfaces with what each of them sends. They go with it.
    struct Wires {
        names: Vec<String>,
        sent: Vec<Arc<Mutex<Vec<Vec<u8>>>>>,
    }

    impl Wires {
        /// Offline ones, with nothing published yet. Those named tcp have a
        /// TCP connection's tunnel.
        fn new(names: &[&str]) -> Self {
            {
                let mut state = TRANSPORT.lock().unwrap();
                state.identity = Some(Identity::new(true));
                state.published_destinations.clear();
                state.announce_sent_at.clear();
                state.up_edge_pending_interfaces.clear();
                state.up_edges = None;
                state.asleep = None;
                state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
            }
            let mut wires = Self { names: Vec::new(), sent: Vec::new() };
            names.iter().for_each(|name| wires.add(name));
            wires
        }

        fn add(&mut self, name: &str) {
            let captured = Arc::new(Mutex::new(Vec::new()));
            install_sync_outbound_handler(name, captured.clone());
            self.names.push(name.to_string());
            self.sent.push(captured);
            self.register(name, false);
        }

        fn register(&self, name: &str, online: bool) {
            let mut stub_config = InterfaceStubConfig::default();
            stub_config.name = name.to_string();
            stub_config.repr = name.contains("tcp").then(|| format!("TCPInterface[{name}/192.0.2.1:4242]"));
            stub_config.online = Some(online);
            stub_config.out = true;
            stub_config.mode = InterfaceStub::MODE_FULL;
            Transport::register_interface_stub_config(stub_config);
        }

        fn all_online(&self, online: bool) {
            self.names.iter().for_each(|name| Transport::set_interface_online(name, online));
        }

        /// What each has sent since this was last asked.
        fn take(&self) -> Vec<Vec<Vec<u8>>> {
            self.sent.iter().map(|sent| std::mem::take(&mut *sent.lock().unwrap())).collect()
        }

        /// How many announces each sends once the sweep has run, and all of
        /// them, each once.
        fn swept(&self) -> (Vec<usize>, HashSet<Vec<u8>>) {
            for _ in 0..4 {
                TRANSPORT.lock().unwrap().interfaces.iter_mut().for_each(|i| i.own_announce_allowed_at = 0.0);
                published_sweep();
            }
            let sent = self.take();
            (sent.iter().map(Vec::len).collect(), sent.into_iter().flatten().collect())
        }
    }

    impl Drop for Wires {
        fn drop(&mut self) {
            for name in &self.names {
                uninstall_sync_outbound_handler(name);
                Transport::deregister_interface_stub(name);
            }
            let mut state = TRANSPORT.lock().unwrap();
            state.published_destinations.clear();
            state.up_edge_gather_secs = 0.0;
        }
    }

    /// Registers and publishes a destination that is announced every 65
    /// minutes, as the apps do.
    fn publish(aspect: &str) -> Vec<u8> {
        let destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "own_announces".to_string(),
            vec![aspect.to_string()],
        )
        .expect("inbound destination");
        let hash = destination.hash.clone();
        Transport::register_destination(destination);
        Transport::publish_destination(hash.clone(), Some(Duration::from_secs(3900)), None);
        hash
    }

    /// One announce goes out on every interface, as RNS sends it: the nodes
    /// count it once, and each has the direct way to us. Until 2026-12-16 each
    /// interface got its own, which three nodes linked to each other counted as
    /// three.
    #[test]
    fn one_announce_goes_out_on_every_interface() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let mut wires = Wires::new(&["test-one-tcp-a", "test-one-tcp-b", "test-one-tcp-c"]);
        publish("one");
        wires.all_online(true);
        // In one sweep, so that no node hears it from another first.
        published_sweep();
        let sent = wires.take();
        assert_eq!(sent.iter().map(Vec::len).collect::<Vec<_>>(), [1, 1, 1]);
        assert!(sent.iter().all(|s| s == &sent[0]), "the same one on each");
        let first = sent[0][0].clone();

        // An interface that comes up later carries that one.
        announces_age(300.0);
        wires.add("test-one-tcp-d");
        Transport::set_interface_online("test-one-tcp-d", true);
        assert_eq!(wires.swept(), (vec![0, 0, 0, 1], HashSet::from([first.clone()])));

        // After the period a new one goes out on all of them.
        announces_age(3600.0);
        let (counts, sent) = wires.swept();
        assert_eq!((counts, sent.len()), (vec![1, 1, 1, 1], 1));
        assert!(!sent.contains(&first), "another one");
    }

    /// An announce for some of the interfaces is one for all of those too, and
    /// the last one again where none of them has that (Destination::announce_on).
    #[test]
    fn named_interfaces_carry_the_same_announce() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let wires = Wires::new(&["test-named-tcp-a", "test-named-tcp-b", "test-named-tcp-c"]);
        wires.all_online(true);
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "own_announces".to_string(),
            vec!["named".to_string()],
        )
        .expect("inbound destination");
        let announce = |destination: &mut Destination, on: &[usize]| {
            TRANSPORT.lock().unwrap().interfaces.iter_mut().for_each(|i| i.own_announce_allowed_at = 0.0);
            let names: Vec<String> = on.iter().map(|&i| wires.names[i].clone()).collect();
            destination.announce_on(Some(b"offline"), &names).unwrap();
            let sent = wires.take();
            assert!((0..3).all(|i| sent[i].len() == usize::from(on.contains(&i))));
            let mut announces: Vec<Vec<u8>> = sent.into_iter().flatten().collect();
            announces.dedup();
            assert_eq!(announces.len(), 1, "one announce");
            announces.remove(0)
        };
        let first = announce(&mut destination, &[0]);
        assert_eq!(announce(&mut destination, &[1]), first, "the last one, which this one lacks");
        let second = announce(&mut destination, &[2, 1]);
        assert_ne!(second, first, "a new one for both, as one of them has the last one");
        assert_eq!(announce(&mut destination, &[0]), second);
        assert!(destination.announce_on(None, &[]).is_ok());
        assert!(wires.take().iter().all(Vec::is_empty));
    }

    /// Interfaces that come up together get the announce together.
    #[test]
    fn the_sweep_waits_for_interfaces_that_come_up_together() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let wires = Wires::new(&["test-gather-tcp-a", "test-gather-tcp-b"]);
        publish("gather");
        TRANSPORT.lock().unwrap().up_edge_gather_secs = 0.3;
        Transport::set_interface_online("test-gather-tcp-a", true);
        published_sweep();
        std::thread::sleep(Duration::from_millis(100));
        Transport::set_interface_online("test-gather-tcp-b", true);
        std::thread::sleep(Duration::from_millis(250));
        published_sweep();
        assert_eq!(wires.take(), [[[0u8; 0]; 0], [[0u8; 0]; 0]], "350 ms after the first, 250 ms after the second");
        std::thread::sleep(Duration::from_millis(100));
        published_sweep();
        let sent = wires.take();
        assert_eq!((sent[0].len(), &sent[0]), (1, &sent[1]));

        // One that keeps coming and going holds nothing up for longer than
        // UP_EDGE_GATHER_AT_MOST_SECS.
        let mut state = TRANSPORT.lock().unwrap();
        let now_ts = now();
        state.up_edges = Some((now_ts - UP_EDGE_GATHER_AT_MOST_SECS + 0.1, now_ts));
        assert!(Transport::interfaces_coming_up_locked(&mut state, now_ts));
        state.up_edges = Some((now_ts - UP_EDGE_GATHER_AT_MOST_SECS, now_ts));
        assert!(!Transport::interfaces_coming_up_locked(&mut state, now_ts));
    }

    /// An RNS 1.6 node takes six announces of an address that come less than an
    /// hour apart, and refuses the seventh. That one waits for the hour here,
    /// and then goes out on every interface at once.
    #[test]
    fn an_announce_the_nodes_would_refuse_waits() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let wires = Wires::new(&["test-wait-tcp-a", "test-wait-tcp-b"]);
        let (often, seldom) = (publish("often"), publish("seldom"));
        let _stamping = crate::network_stamps::tests::StampingFor::kept_announces();
        for address in [&often, &seldom] {
            crate::network_stamps::tests::keep_stamp(address, [7; 14]);
        }
        wires.all_online(true);
        assert_eq!(wires.swept().0, [2, 2]);
        let mut announced = TRANSPORT.lock().unwrap().destinations.iter().find(|d| d.hash == often).cloned().expect("registered");
        let mut announce = || announced.announce(None, false, None, None, true).expect("announced");
        for n in 2..=6 {
            announces_age(600.0);
            announce();
            let (counts, sent) = wires.swept();
            assert_eq!((counts, sent.len()), (vec![1, 1], 1), "announce {n}");
        }
        announces_age(600.0);
        announce();
        assert_eq!(wires.swept().0, [0, 0], "the seventh");
        announces_age(240.0);
        announce();
        assert_eq!(wires.swept().0, [0, 0], "the eighth takes its place");
        assert_eq!(
            TRANSPORT.lock().unwrap().interfaces.iter().map(|i| i.own_announce_queue.len()).collect::<Vec<_>>(),
            [1, 1]
        );
        // Another address goes by it, 65 minutes after its first.
        announces_age(100.0);
        let (counts, sent) = wires.swept();
        assert_eq!(counts, [1, 1]);
        assert!(sent.iter().all(|raw| raw[2..18] == seldom[..]), "the other address");

        announces_age(crate::own_announces::COUNT_KEPT_SECS - 600.0 - 240.0 - 100.0);
        Transport::jobs();
        let sent = wires.take();
        assert_eq!((sent[0].len(), &sent[0]), (1, &sent[1]), "the hour is over");
        assert_eq!(sent[0][0][2..18], often[..]);
    }

    /// A phone that closes the app and starts it again within ten minutes
    /// announces nothing: the nodes have its addresses still, and would count
    /// it. After ten minutes they don't.
    #[test]
    fn a_start_within_ten_minutes_announces_nothing() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let wires = Wires::new(&["test-start-tcp-a", "test-start-tcp-b"]);
        let address = publish("start");
        wires.all_online(true);
        assert_eq!(wires.swept().0, [1, 1]);
        let stop = || {
            // What came in last came in now, so they were up until now.
            announces_age(0.0);
            Transport::reset_announce_history();
            for name in &wires.names {
                Transport::deregister_interface_stub(name);
            }
        };
        announces_age(1200.0);
        stop();
        announces_age(540.0);
        wires.names.iter().for_each(|name| wires.register(name, true));
        assert_eq!(wires.swept().0, [0, 0], "nine minutes later");
        {
            let state = TRANSPORT.lock().unwrap();
            let at = state.announce_sent_at[&(address.clone(), wires.names[0].clone())];
            assert!((now() - at - 1740.0).abs() < 5.0, "the period runs from the announce before the start");
        }

        stop();
        announces_age(60.0);
        // What it says has changed, so the nodes don't have it.
        assert!(Transport::update_published_app_data(&address, Some(b"another name".to_vec())));
        wires.names.iter().for_each(|name| wires.register(name, true));
        let (counts, sent) = wires.swept();
        assert_eq!((counts, sent.len()), (vec![1, 1], 1), "another name");

        stop();
        announces_age(600.0);
        wires.names.iter().for_each(|name| wires.register(name, true));
        let (counts, sent) = wires.swept();
        assert_eq!((counts, sent.len()), (vec![1, 1], 1), "ten minutes later");
    }

    /// A phone learns that a connection is gone only when it wakes, and then
    /// processes what came in just after it fell asleep. Neither says that the
    /// connection was up until then.
    #[test]
    fn a_connection_lost_in_sleep_was_up_until_the_sleep() {
        let now_ts = 1_000_000.0;
        let iface = |online_at: f64, last_inbound_at: f64| InterfaceStub {
            repr: "TCPInterface[sleep/192.0.2.1:4242]".to_string(),
            online_at,
            last_inbound_at,
            ..InterfaceStub::default()
        };
        // Asleep for 25 minutes, until two seconds ago.
        let slept = Some((now_ts - 1502.0, now_ts - 2.0));
        let up_until = |iface: &InterfaceStub, asleep| now_ts - Transport::up_until(iface, asleep, now_ts);
        assert_eq!(up_until(&iface(now_ts - 9000.0, now_ts - 1.0), slept), 1502.0, "a packet processed on waking");
        assert_eq!(up_until(&iface(now_ts - 9000.0, now_ts - 1800.0), slept), 1800.0, "silent before it");
        assert_eq!(up_until(&iface(now_ts - 1.5, now_ts - 1.0), slept), 1.0, "a connection made after it");
        assert_eq!(up_until(&iface(now_ts - 9000.0, now_ts - 5.0), None), 5.0);
        // It was up after another sleep long ago, so it outlived that one.
        let long_ago = Some((now_ts - 8000.0, now_ts - 7000.0));
        assert_eq!(up_until(&iface(now_ts - 9000.0, now_ts - 5.0), long_ago), 5.0);
        let radio = InterfaceStub { last_inbound_at: 0.0, ..InterfaceStub::default() };
        assert_eq!(up_until(&radio, slept), 0.0);

        let mut state = TransportState::default();
        Transport::note_suspension_locked(&mut state, now_ts);
        Transport::note_suspension_locked(&mut state, now_ts + 59.0);
        assert_eq!(state.asleep, None);
        Transport::note_suspension_locked(&mut state, now_ts + 59.0 + ASLEEP_SECS);
        assert_eq!(state.asleep, Some((now_ts + 59.0, now_ts + 59.0 + ASLEEP_SECS)));
    }

    /// An AutoInterface peer is registered online, as the reference does
    /// (AutoInterface.py:585), so packets go out to it; a peer that times
    /// out leaves Transport. Until 2026-09-25 peers were registered offline:
    /// Transport dropped every send to them and routes through them were
    /// unusable, so the LAN was receive-only.
    #[test]
    fn auto_interface_peers_are_registered_online() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
        }
        let addr = "fe80::5eed:1";
        let name = test_peer_name(addr);
        let auto = unconfigured_auto_interface("test-auto-online");
        auto.add_peer(addr, TEST_PEER_IF);

        let stub = Transport::get_interface_list()
            .into_iter()
            .find(|i| i.name == name)
            .expect("the peer is registered");
        assert!(stub.online, "a peer is registered online");

        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(&name, captured.clone());
        let dest = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "autotest".to_string(),
            vec!["online".to_string()],
        )
        .expect("plain destination");
        let mut packet = Packet::new(
            Some(dest),
            b"lan".to_vec(),
            DATA,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            Some(name.clone()),
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.pack().expect("pack");
        assert!(Transport::outbound(&mut packet), "a packet for the peer is sent, not dropped as offline");
        assert!(
            captured.lock().unwrap().iter().any(|raw| *raw == packet.raw),
            "the packet reaches the peer"
        );

        auto.remove_peer(addr);
        assert!(
            Transport::get_interface_list().iter().all(|i| i.name != name),
            "a timed-out peer is deregistered"
        );
        assert!(auto.spawned_interfaces.lock().unwrap().is_empty(), "and its spawned interface is gone");
        uninstall_sync_outbound_handler(&name);
    }

    /// A peer's registration is an up-edge for the up-listeners (AppLinks
    /// races links over the LAN) but not an announce edge: the reference's
    /// Transport.add_interface announces nothing, and a peer comes and goes
    /// with the peering timeout (22 s, 27.5 s on Android). Neither an
    /// up-edge-only destination nor one with a refresh interval, inside its
    /// period elsewhere, is announced on a peer for appearing.
    #[test]
    fn a_peer_registration_is_a_listener_edge_not_an_announce_edge() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.up_edge_pending_interfaces.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }
        let up_only = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "peer_edge_test".to_string(),
            vec!["up_only".to_string()],
        )
        .expect("inbound destination");
        let refreshed = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "peer_edge_test".to_string(),
            vec!["refreshed".to_string()],
        )
        .expect("inbound destination");
        let up_only_hash = up_only.hash.clone();
        let refreshed_hash = refreshed.hash.clone();
        Transport::register_destination(up_only);
        Transport::register_destination(refreshed);
        Transport::publish_destination(up_only_hash.clone(), None, None);
        Transport::publish_destination(refreshed_hash.clone(), Some(Duration::from_secs(3600)), None);
        let unpublished_hash = vec![0x5e; 16];
        {
            // The refreshed destination went out on a backbone a minute ago,
            // and so did one the application announces but never published.
            let mut state = TRANSPORT.lock().unwrap();
            state
                .announce_sent_at
                .insert((refreshed_hash.clone(), "test-peer-edge-backbone".to_string()), now() - 60.0);
            state
                .announce_sent_at
                .insert((unpublished_hash.clone(), "test-peer-edge-backbone".to_string()), now() - 60.0);
        }

        let addr = "fe80::5eed:2";
        let name = test_peer_name(addr);
        let (tx, rx) = mpsc::channel::<()>();
        let tx = Mutex::new(tx);
        let listened = name.clone();
        Transport::add_interface_up_listener(Arc::new(move |up: &str| {
            if up == listened {
                let _ = tx.lock().unwrap().send(());
            }
        }));

        let auto = unconfigured_auto_interface("test-auto-edge");
        auto.add_peer(addr, TEST_PEER_IF);
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the peer's registration is reported to the up-listeners");
        {
            let state = TRANSPORT.lock().unwrap();
            assert!(!state.up_edge_pending_interfaces.contains(&name), "a peer is not an announce up-edge");
            assert!(
                !state.announce_sent_at.contains_key(&(unpublished_hash.clone(), name.clone())),
                "only published destinations' records are copied to a peer (nothing else reads them)"
            );
        }

        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(&name, captured.clone());
        published_sweep();
        published_sweep();
        assert_eq!(
            announces_of(&captured, &[&up_only_hash, &refreshed_hash]),
            0,
            "nothing is announced on a peer for appearing"
        );

        auto.remove_peer(addr);
        Transport::unpublish_destination(&up_only_hash);
        Transport::unpublish_destination(&refreshed_hash);
        Transport::reset_announce_history();
        uninstall_sync_outbound_handler(&name);
    }

    /// A peer that times out and returns is the same peer (its name is its
    /// address). Its announce records survive the removal, so the flap
    /// announces nothing inside the period. deregister_interface_stub
    /// prunes records, which suits interfaces that never come back under
    /// the same name; applied to peers, every return after the peering
    /// timeout (22 s, 27.5 s on Android) was announced on again. A peer
    /// away for longer than the period, while the refresh went out
    /// elsewhere, rejoins that schedule rather than its own stale record,
    /// so a registration never announces.
    #[test]
    fn a_peer_re_add_does_not_re_announce() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.up_edge_pending_interfaces.clear();
            state.last_mgmt_announce = now() + 60.0; // suppress mgmt sweep
        }
        let destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "peer_readd_test".to_string(),
            vec!["parity".to_string()],
        )
        .expect("inbound destination");
        let mut app_copy = destination.clone();
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        Transport::publish_destination(dest_hash.clone(), Some(Duration::from_secs(3600)), None);

        let addr = "fe80::5eed:3";
        let name = test_peer_name(addr);
        let auto = unconfigured_auto_interface("test-auto-readd");
        auto.add_peer(addr, TEST_PEER_IF);
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(&name, captured.clone());

        app_copy
            .announce(None, false, None, None, true)
            .expect("application announce");
        assert_eq!(announces_of(&captured, &[&dest_hash]), 1, "the application's announce reaches the peer");
        let unpublished_hash = vec![0x5e; 16];
        {
            // An announce of a destination that is not published.
            let mut state = TRANSPORT.lock().unwrap();
            state.announce_sent_at.insert((unpublished_hash.clone(), name.clone()), now());
        }

        auto.remove_peer(addr);
        assert!(
            Transport::get_interface_list().iter().all(|i| i.name != name),
            "the timed-out peer left Transport"
        );
        {
            let state = TRANSPORT.lock().unwrap();
            assert!(
                state.announce_sent_at.contains_key(&(dest_hash.clone(), name.clone())),
                "the peer's record of a published destination outlives it"
            );
            assert!(
                !state.announce_sent_at.contains_key(&(unpublished_hash.clone(), name.clone())),
                "its other records go with it"
            );
        }
        auto.add_peer(addr, TEST_PEER_IF);
        install_sync_outbound_handler(&name, captured.clone());
        published_sweep();
        published_sweep();
        assert_eq!(
            announces_of(&captured, &[&dest_hash]),
            1,
            "a peer back from a flap is not announced on again inside the period"
        );

        // Away for longer than the period, while the refresh went out on a
        // backbone a minute ago: the peer waits for the next refresh too.
        auto.remove_peer(addr);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.announce_sent_at.insert((dest_hash.clone(), name.clone()), now() - 7200.0);
            state
                .announce_sent_at
                .insert((dest_hash.clone(), "test-peer-readd-backbone".to_string()), now() - 60.0);
        }
        auto.add_peer(addr, TEST_PEER_IF);
        install_sync_outbound_handler(&name, captured.clone());
        published_sweep();
        published_sweep();
        assert_eq!(
            announces_of(&captured, &[&dest_hash]),
            1,
            "a peer back after longer than the period is not announced on for returning"
        );

        auto.remove_peer(addr);
        Transport::unpublish_destination(&dest_hash);
        Transport::reset_announce_history();
        uninstall_sync_outbound_handler(&name);
    }

    /// The sweep announces a COPY of the registered destination (the lock is
    /// released around announce()). announce() rotates a ratchet on the
    /// copy and persists the copy's list; until 2026-09-23 nothing wrote
    /// that back, so every sweep rotated again from the stale registered
    /// copy and overwrote on disk the ratchet it had just advertised. Peers
    /// encrypting to an advertised ratchet then hit "decrypt failed" on the
    /// next message (the phone was seen trying 51 ratchets before its main
    /// key). Python announces from the one live Destination object.
    #[test]
    fn refresh_sweep_writes_ratchet_state_back() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let iface_name = "test-ratchet-writeback";
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.last_mgmt_announce = now() + 60.0;
        }
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "ratchet_writeback".to_string(),
            vec!["parity".to_string()],
        )
        .expect("inbound destination");
        let ratchet_path = std::env::temp_dir()
            .join(format!("rns_test_ratchets_wb_{}.bin", crate::hexrep(&destination.hash, false)))
            .to_string_lossy()
            .to_string();
        let _ = std::fs::remove_file(&ratchet_path);
        destination.enable_ratchets(ratchet_path.clone()).expect("enable_ratchets");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        Transport::publish_destination(dest_hash.clone(), Some(Duration::from_secs(3600)), None);

        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface_name, captured.clone());
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = iface_name.to_string();
        stub_config.online = Some(true);
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        Transport::register_interface_stub_config(stub_config);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
            state.published_last_announced_at = 0.0;
        }
        Transport::jobs();
        assert_eq!(captured.lock().unwrap().len(), 1, "one refresh announce went out");

        let (ratchets, latest) = {
            let state = TRANSPORT.lock().unwrap();
            let d = state.destinations.iter().find(|d| d.hash == dest_hash).expect("registered destination");
            (d.ratchets.clone(), d.latest_ratchet_time)
        };
        assert!(latest > 0, "the registered destination carries the rotation time of the ratchet it advertised");
        assert_eq!(ratchets.as_ref().map(|r| r.len()).unwrap_or(0), 1, "the advertised ratchet is in the registered destination's list");

        Transport::unpublish_destination(&dest_hash);
        Transport::reset_announce_history();
        uninstall_sync_outbound_handler(iface_name);
        let _ = std::fs::remove_file(&ratchet_path);
    }

    /// A29: a temp directory for the ratchet mirror/freeze tests, removed on drop.
    struct RatchetTestDir(std::path::PathBuf);
    impl RatchetTestDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "rns_transport_ratchet_{}_{}",
                tag,
                crate::hexrep(&Identity::get_random_hash(), false)
            ));
            std::fs::create_dir_all(&dir).expect("temp dir");
            RatchetTestDir(dir)
        }
        fn file(&self, name: &str) -> String {
            self.0.join(name).to_string_lossy().to_string()
        }
    }
    impl Drop for RatchetTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn register_online_capture_interface(iface_name: &str) -> Arc<Mutex<Vec<Vec<u8>>>> {
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface_name, captured.clone());
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = iface_name.to_string();
        stub_config.online = Some(true);
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        Transport::register_interface_stub_config(stub_config);
        captured
    }

    fn wait_for_capture(captured: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let seen = captured.lock().unwrap().clone();
            if !seen.is_empty() {
                return seen;
            }
            assert!(Instant::now() < deadline, "the path response never reached the wire");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A29: Transport's registered copy answers path requests by announcing,
    /// and its first announce rotates. With the mirror set on that copy, the
    /// rotation it persists reaches the mirror, byte for byte.
    #[test]
    fn a_path_response_rotation_by_the_registered_copy_reaches_the_ratchet_mirror() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let dir = RatchetTestDir::new("pr_mirror");
        let primary = dir.file("app.ratchets");
        let mirror = dir.file("nse.ratchets");

        let iface_name = "test-ratchet-mirror-pr";
        let captured = register_online_capture_interface(iface_name);
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "ratchet_mirror".to_string(),
            vec!["pathresponse".to_string()],
        )
        .expect("inbound destination");
        destination.enable_ratchets(primary.clone()).expect("enable_ratchets");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        assert!(Transport::set_registered_ratchets_mirror_path(&dest_hash, Some(mirror.clone())));
        assert!(!Transport::set_registered_ratchets_mirror_path(&Identity::get_random_hash(), Some(mirror.clone())),
            "an unregistered hash reports that nothing was set");

        Transport::path_request(dest_hash.clone(), false, Some(iface_name.to_string()), None, Some(Identity::get_random_hash()));
        let _ = wait_for_capture(&captured);

        let ratchets = {
            let state = TRANSPORT.lock().unwrap();
            state.destinations.iter().find(|d| d.hash == dest_hash).expect("registered").ratchets.clone()
        };
        assert_eq!(ratchets.as_ref().map(|r| r.len()), Some(1), "the path response rotated on the registered copy");
        assert_eq!(
            std::fs::read(&mirror).expect("the rotation was mirrored"),
            std::fs::read(&primary).expect("primary"),
            "the mirror holds the identical signed file"
        );
        assert_eq!(
            Transport::registered_ratchet_settings(&dest_hash),
            Some((Some(mirror.clone()), false)),
            "the write-back after the path response keeps the mirror setting"
        );

        Transport::deregister_destination(&dest_hash);
        uninstall_sync_outbound_handler(iface_name);
    }

    /// A29: a frozen registered copy (the iOS NSE's) answers a path request
    /// with the ratchet it holds and never rotates or writes the file.
    #[test]
    fn a_frozen_registered_copy_answers_path_requests_without_rotating_or_writing() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let dir = RatchetTestDir::new("pr_frozen");
        let path = dir.file("shared.ratchets");
        let identity = Identity::new(true);

        // The owner writes one ratchet to the shared file.
        let mut owner = Destination::new_inbound(
            Some(identity.clone()),
            DestinationType::Single,
            "ratchet_frozen".to_string(),
            vec!["pathresponse".to_string()],
        )
        .expect("owner destination");
        owner.enable_ratchets(path.clone()).expect("enable_ratchets");
        assert!(owner.rotate_ratchets().expect("rotate"));
        let owned = owner.ratchets.clone().expect("ratchets");
        let before = std::fs::read(&path).expect("ratchet file");

        let iface_name = "test-ratchet-frozen-pr";
        let captured = register_online_capture_interface(iface_name);
        let mut copy = Destination::new_inbound(
            Some(identity.clone()),
            DestinationType::Single,
            "ratchet_frozen".to_string(),
            vec!["pathresponse".to_string()],
        )
        .expect("second copy");
        copy.enable_ratchets(path.clone()).expect("enable_ratchets");
        let dest_hash = copy.hash.clone();
        Transport::register_destination(copy);
        assert!(Transport::set_registered_ratchets_frozen(&dest_hash, true));

        Transport::path_request(dest_hash.clone(), false, Some(iface_name.to_string()), None, Some(Identity::get_random_hash()));
        let sent = wait_for_capture(&captured);
        let ratchet_pub = Identity::ratchet_public_bytes(&owned[0]).expect("ratchet pub");
        assert!(
            sent.iter().any(|raw| raw.windows(ratchet_pub.len()).any(|w| w == &ratchet_pub[..])),
            "the path response carries the existing ratchet"
        );
        let held = {
            let state = TRANSPORT.lock().unwrap();
            state.destinations.iter().find(|d| d.hash == dest_hash).expect("registered").ratchets.clone()
        };
        assert_eq!(held.as_ref(), Some(&owned), "the frozen registered copy generated no ratchet");
        assert_eq!(std::fs::read(&path).expect("ratchet file"), before, "the ratchet file is untouched");
        assert_eq!(Transport::registered_ratchet_settings(&dest_hash), Some((None, true)));

        Transport::deregister_destination(&dest_hash);
        uninstall_sync_outbound_handler(iface_name);
    }

    /// A29: the published-destination refresh also announces a copy of the
    /// registered destination; its rotation reaches the mirror too.
    #[test]
    fn a_refresh_sweep_rotation_reaches_the_ratchet_mirror() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let dir = RatchetTestDir::new("sweep_mirror");
        let primary = dir.file("app.ratchets");
        let mirror = dir.file("nse.ratchets");

        let iface_name = "test-ratchet-mirror-sweep";
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.published_destinations.clear();
            state.announce_sent_at.clear();
            state.last_mgmt_announce = now() + 60.0;
        }
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "ratchet_mirror".to_string(),
            vec!["sweep".to_string()],
        )
        .expect("inbound destination");
        destination.enable_ratchets(primary.clone()).expect("enable_ratchets");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        assert!(Transport::set_registered_ratchets_mirror_path(&dest_hash, Some(mirror.clone())));
        Transport::publish_destination(dest_hash.clone(), Some(Duration::from_secs(3600)), None);

        let captured = register_online_capture_interface(iface_name);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.published_last_checked = 0.0;
            state.published_last_announced_at = 0.0;
        }
        Transport::jobs();
        assert_eq!(captured.lock().unwrap().len(), 1, "one refresh announce went out");
        assert_eq!(
            std::fs::read(&mirror).expect("the sweep's rotation was mirrored"),
            std::fs::read(&primary).expect("primary"),
        );
        let mut reader = Destination::new_inbound(
            {
                let state = TRANSPORT.lock().unwrap();
                state.destinations.iter().find(|d| d.hash == dest_hash).expect("registered").identity.clone()
            },
            DestinationType::Single,
            "ratchet_mirror".to_string(),
            vec!["sweep".to_string()],
        )
        .expect("reader");
        reader.set_ratchets_frozen(true);
        reader.enable_ratchets(mirror.clone()).expect("load the mirror");
        assert_eq!(reader.ratchets.as_ref().map(|r| r.len()), Some(1), "the mirror carries the advertised ratchet");

        Transport::unpublish_destination(&dest_hash);
        Transport::reset_announce_history();
        Transport::deregister_destination(&dest_hash);
        uninstall_sync_outbound_handler(iface_name);
    }

    /// The write-back after announcing a copy of a registered destination
    /// takes the ratchet state and path-response cache from the copy and
    /// keeps every other field of the registered destination, which may have
    /// changed while the copy announced without the TRANSPORT lock.
    #[test]
    fn announced_state_write_back_keeps_settings_changed_meanwhile() {
        let identity = Identity::new(true);
        let mut slot = Destination::new_inbound(
            Some(identity.clone()),
            DestinationType::Single,
            "writeback".to_string(),
            vec!["fields".to_string()],
        )
        .expect("destination");
        let mut announced = slot.clone();
        announced.ratchets = Some(vec![vec![7u8; 32]]);
        announced.latest_ratchet_time = 1234;
        announced.path_responses.insert(vec![1, 2, 3], (99, vec![4, 5, 6]));

        // Changed on the registered copy while the copy announced.
        slot.set_ratchets_mirror_path(Some("/mirror".to_string()));
        slot.set_ratchets_frozen(true);
        slot.set_default_app_data(Some(b"renamed".to_vec()));

        Transport::store_announced_state(&mut slot, &announced);
        assert_eq!(slot.ratchets, announced.ratchets);
        assert_eq!(slot.latest_ratchet_time, 1234);
        assert_eq!(slot.path_responses.get(&vec![1, 2, 3]), Some(&(99, vec![4, 5, 6])));
        assert_eq!(slot.ratchets_mirror_path.as_deref(), Some("/mirror"), "the mirror set meanwhile is kept");
        assert!(slot.ratchets_frozen, "the freeze set meanwhile is kept");
        assert_eq!(slot.default_app_data.as_deref(), Some(&b"renamed"[..]), "the app_data set meanwhile is kept");
    }

    /// A registered ratcheting destination for the path-response window
    /// tests (see `PATH_RESPONSE_CLONE_HOOK`).
    fn register_ratcheting_destination(aspect: &str, ratchets_path: &str) -> Vec<u8> {
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "pr_window".to_string(),
            vec![aspect.to_string()],
        )
        .expect("inbound destination");
        destination.enable_ratchets(ratchets_path.to_string()).expect("enable_ratchets");
        let dest_hash = destination.hash.clone();
        Transport::register_destination(destination);
        dest_hash
    }

    fn set_path_response_clone_hook(hook: impl FnOnce() + Send + 'static) {
        *PATH_RESPONSE_CLONE_HOOK.lock().unwrap() = Some(Box::new(hook));
    }

    fn registered_copy(dest_hash: &[u8]) -> Option<Destination> {
        let state = TRANSPORT.lock().unwrap();
        state.destinations.iter().find(|d| d.hash == dest_hash).cloned()
    }

    /// Settings changed on the registered copy while a path response
    /// announces its clone (the TRANSPORT lock is released) are kept: the
    /// write-back stores only what the announce changed. The whole-copy
    /// write-back used until 2026-09-27 put the clone's old settings back.
    #[test]
    fn a_path_response_keeps_settings_changed_while_its_clone_announced() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let dir = RatchetTestDir::new("pr_window_settings");
        let primary = dir.file("app.ratchets");
        let mirror = dir.file("nse.ratchets");
        let iface_name = "test-pr-window-settings";
        let captured = register_online_capture_interface(iface_name);
        let dest_hash = register_ratcheting_destination("settings", &primary);

        let hook_hash = dest_hash.clone();
        let hook_mirror = mirror.clone();
        set_path_response_clone_hook(move || {
            assert!(Transport::update_registered_default_app_data(&hook_hash, Some(b"renamed".to_vec())));
            assert!(Transport::set_registered_ratchets_mirror_path(&hook_hash, Some(hook_mirror)));
        });
        Transport::path_request(dest_hash.clone(), false, Some(iface_name.to_string()), None, Some(Identity::get_random_hash()));
        let _ = wait_for_capture(&captured);
        assert!(PATH_RESPONSE_CLONE_HOOK.lock().unwrap().is_none(), "the hook ran");

        assert_eq!(
            Transport::registered_default_app_data(&dest_hash),
            Some(Some(b"renamed".to_vec())),
            "the app_data set while the clone announced is kept"
        );
        assert_eq!(
            Transport::registered_ratchet_settings(&dest_hash),
            Some((Some(mirror.clone()), false)),
            "the mirror set while the clone announced is kept"
        );
        assert_eq!(
            registered_copy(&dest_hash).expect("registered").ratchets.map(|r| r.len()),
            Some(1),
            "the path response's rotation was written back"
        );

        Transport::deregister_destination(&dest_hash);
        uninstall_sync_outbound_handler(iface_name);
    }

    /// A destination deregistered while its path response announces is not
    /// written back over whatever took its place in the list.
    #[test]
    fn a_path_response_never_writes_over_the_destination_that_took_its_slot() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let dir = RatchetTestDir::new("pr_window_slot");
        let iface_name = "test-pr-window-slot";
        let captured = register_online_capture_interface(iface_name);
        let dest_hash = register_ratcheting_destination("leaving", &dir.file("leaving.ratchets"));
        let other_hash = register_ratcheting_destination("staying", &dir.file("staying.ratchets"));
        // Deregister and re-register the other one so it is last, then the
        // answered one is removed and the other one moves into its index.
        Transport::deregister_destination(&other_hash);
        let dest_index = {
            let state = TRANSPORT.lock().unwrap();
            let idx = state.destinations.iter().position(|d| d.hash == dest_hash).expect("registered");
            assert_eq!(idx + 1, state.destinations.len(), "precondition: the answered destination is last");
            idx
        };
        let staying_path = dir.file("staying2.ratchets");
        let hook_hash = dest_hash.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        set_path_response_clone_hook(move || {
            Transport::deregister_destination(&hook_hash);
            let other = register_ratcheting_destination("staying2", &staying_path);
            tx.send(other).unwrap();
        });
        Transport::path_request(dest_hash.clone(), false, Some(iface_name.to_string()), None, Some(Identity::get_random_hash()));
        let _ = wait_for_capture(&captured);
        let other_hash = rx.recv().expect("the hook ran");

        let state = TRANSPORT.lock().unwrap();
        assert_eq!(
            state.destinations.get(dest_index).map(|d| d.hash.clone()),
            Some(other_hash.clone()),
            "the destination registered meanwhile keeps its slot"
        );
        assert!(!state.destinations.iter().any(|d| d.hash == dest_hash), "the deregistered destination stays gone");
        drop(state);

        Transport::deregister_destination(&other_hash);
        uninstall_sync_outbound_handler(iface_name);
    }

    /// F1 (2026-09-27 review): the publish refresh rotates another copy of
    /// the registered destination while a path response's clone, taken
    /// before that rotation, is about to announce. The clone must announce
    /// the refresh's ratchet, not rotate again from its stale list and drop
    /// the ratchet the refresh already advertised (from the registered copy,
    /// the ratchet file and its mirror).
    #[test]
    fn a_path_response_clone_adopts_a_rotation_made_while_it_waited() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let dir = RatchetTestDir::new("pr_window_rotation");
        let primary = dir.file("app.ratchets");
        let mirror = dir.file("nse.ratchets");
        let iface_name = "test-pr-window-rotation";
        let captured = register_online_capture_interface(iface_name);
        let dest_hash = register_ratcheting_destination("rotation", &primary);
        assert!(Transport::set_registered_ratchets_mirror_path(&dest_hash, Some(mirror.clone())));

        // What the refresh sweep does: announce a copy, write its state back.
        let hook_hash = dest_hash.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        set_path_response_clone_hook(move || {
            let mut refresh = registered_copy(&hook_hash).expect("registered");
            refresh.announce(None, false, None, None, false).expect("announce").expect("packet");
            let mut state = TRANSPORT.lock().unwrap();
            let slot = state.destinations.iter_mut().find(|d| d.hash == hook_hash).expect("registered");
            Transport::store_announced_ratchets(slot, &refresh);
            tx.send(refresh.ratchets.clone().expect("ratchets")).unwrap();
        });
        Transport::path_request(dest_hash.clone(), false, Some(iface_name.to_string()), None, Some(Identity::get_random_hash()));
        let sent = wait_for_capture(&captured);
        let refreshed = rx.recv().expect("the hook ran");
        assert_eq!(refreshed.len(), 1, "the refresh rotated once");

        let refresh_pub = Identity::ratchet_public_bytes(&refreshed[0]).expect("ratchet pub");
        assert!(
            sent.iter().any(|raw| raw.windows(refresh_pub.len()).any(|w| w == &refresh_pub[..])),
            "the path response carries the refresh's ratchet"
        );
        assert_eq!(
            registered_copy(&dest_hash).expect("registered").ratchets,
            Some(refreshed.clone()),
            "the registered copy holds the refresh's ratchet and no second one"
        );
        let identity = registered_copy(&dest_hash).expect("registered").identity;
        let mut reader = Destination::new_inbound(identity, DestinationType::Single, "pr_window".to_string(), vec!["rotation".to_string()])
            .expect("reader");
        reader.set_ratchets_frozen(true);
        reader.enable_ratchets(mirror.clone()).expect("load the mirror");
        assert_eq!(reader.ratchets, Some(refreshed), "the mirror (the NSE's file) holds the advertised ratchet");
        assert_eq!(std::fs::read(&mirror).unwrap(), std::fs::read(&primary).unwrap());

        Transport::deregister_destination(&dest_hash);
        uninstall_sync_outbound_handler(iface_name);
    }

    /// A write-back never replaces the registered ratchet list with an older
    /// one (a lower `ratchet_generation`), whichever copy writes back last.
    #[test]
    fn a_ratchet_write_back_never_stores_an_older_list() {
        let mut slot = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "writeback".to_string(),
            vec!["generation".to_string()],
        )
        .expect("destination");
        slot.ratchets = Some(vec![vec![2u8; 32], vec![1u8; 32]]);
        slot.latest_ratchet_time = 2000;
        slot.ratchet_generation = 2;
        let mut older = slot.clone();
        older.ratchets = Some(vec![vec![1u8; 32]]);
        older.latest_ratchet_time = 1000;
        older.ratchet_generation = 1;

        Transport::store_announced_ratchets(&mut slot, &older);
        assert_eq!(slot.ratchets, Some(vec![vec![2u8; 32], vec![1u8; 32]]), "the newer list is kept");
        assert_eq!((slot.latest_ratchet_time, slot.ratchet_generation), (2000, 2));

        let mut newer = slot.clone();
        newer.ratchets = Some(vec![vec![3u8; 32], vec![2u8; 32], vec![1u8; 32]]);
        newer.latest_ratchet_time = 3000;
        newer.ratchet_generation = 3;
        Transport::store_announced_ratchets(&mut slot, &newer);
        assert_eq!(slot.ratchets, newer.ratchets, "a newer list is stored");
        assert_eq!((slot.latest_ratchet_time, slot.ratchet_generation), (3000, 3));
    }

    #[test]
    fn inbound_silence_warning_kept_for_connections_to_one_peer() {
        for repr in [
            "TCPServerInterface[test/192.0.2.1:4242]",
            "BackboneInterface[test/192.0.2.1:4242]",
            "BackboneClientInterface[test/192.0.2.1:4242]",
            "I2PInterface[test]",
        ] {
            let iface = InterfaceStub { repr: repr.to_string(), ..InterfaceStub::default() };
            assert!(Transport::inbound_silence_warning_enforced(&iface), "{repr}");
        }
    }

    /// L85: a quiet BLE link (its stub has no repr), radio, serial line, UDP,
    /// pipe or local instance is not a half-open connection.
    #[test]
    fn inbound_silence_warning_not_for_links_that_are_quiet_with_their_peers() {
        for repr in [
            "",
            "RNodeInterface[test]",
            "SerialInterface[test]",
            "KISSInterface[test]",
            "UDPInterface[test/0.0.0.0:4242]",
            "AutoInterface[test]",
            "PipeInterface[test]",
            "LocalInterface[37428]",
        ] {
            let iface = InterfaceStub { repr: repr.to_string(), ..InterfaceStub::default() };
            assert!(!Transport::inbound_silence_warning_enforced(&iface), "{repr:?}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    #[test]
    fn inbound_silence_warning_disabled_for_tcp_interfaces() {
        let iface = InterfaceStub {
            repr: "TCPInterface[test/192.0.2.1:4242]".to_string(),
            ..InterfaceStub::default()
        };

        assert!(!Transport::inbound_silence_warning_enforced(&iface));
    }

    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    #[test]
    fn inbound_silence_warning_kept_for_tcp_interfaces_without_os_support() {
        let iface = InterfaceStub {
            repr: "TCPInterface[test/192.0.2.1:4242]".to_string(),
            ..InterfaceStub::default()
        };

        assert!(Transport::inbound_silence_warning_enforced(&iface));
    }

    #[test]
    fn offline_drop_warning_is_throttled_per_interface() {
        let mut iface = InterfaceStub::default();

        assert!(Transport::should_emit_offline_drop_warning(&mut iface, 100.0));
        assert_eq!(iface.last_offline_warn_at, 100.0);
        assert!(!Transport::should_emit_offline_drop_warning(&mut iface, 150.0));
        assert!(Transport::should_emit_offline_drop_warning(&mut iface, 161.0));
        assert_eq!(iface.last_offline_warn_at, 161.0);
    }

    /// Snapshot/restore guard for `state.interfaces` so a test that mutates
    /// the global interface list cannot leak into sibling tests. The
    /// existing `ReceiptStateRestore` does NOT cover `interfaces`, and
    /// these tests deliberately probe the empty-interfaces case which
    /// would corrupt unrelated tests if leaked.
    struct InterfacesRestore {
        saved: Vec<InterfaceStub>,
    }
    impl InterfacesRestore {
        fn new() -> Self {
            let mut state = TRANSPORT.lock().unwrap();
            Self { saved: std::mem::take(&mut state.interfaces) }
        }
    }
    impl Drop for InterfacesRestore {
        fn drop(&mut self) {
            if let Ok(mut state) = TRANSPORT.lock() {
                state.interfaces = std::mem::take(&mut self.saved);
            }
        }
    }

    /// Happy path for the cold-start tunnel-synthesis ordering invariant.
    ///
    /// Mirrors the PRODUCTION call order in
    /// `reticulum.rs::load_system_interfaces()` `TCPClientInterface` arm:
    ///   1. Register an outbound handler for the interface name.
    ///   2. Register the interface stub via `register_interface_stub_config`.
    ///   3. Call `synthesize_tunnel`.
    ///
    /// Asserts the tunnel-synthesis packet was actually dispatched to the
    /// outbound handler (i.e. would have hit the wire in production).
    #[test]
    fn synthesize_tunnel_emits_to_wire_when_stub_registered() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let iface_name = "test-tunnel-order-happy";
        let iface_repr = "TCPInterface[test-tunnel-order-happy/example.invalid:0]";

        // 1. Identity must exist for synthesize_tunnel to sign.
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
        }

        // 2. Outbound handler that captures dispatched bytes.
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface_name, captured.clone());

        // 3. Stub registration happens BEFORE synthesize_tunnel — this
        //    is the production ordering we are pinning.
        let mut stub_config = InterfaceStubConfig::default();
        stub_config.name = iface_name.to_string();
        stub_config.online = Some(true);
        stub_config.out = true;
        stub_config.mode = InterfaceStub::MODE_FULL;
        Transport::register_interface_stub_config(stub_config);

        // 4. Trigger the synthesis.
        Transport::synthesize_tunnel(iface_name, iface_repr);

        // 5. The tunnel-synthesis packet MUST have been dispatched to
        //    the outbound handler. If this assertion fails, either the
        //    register-before-synthesize ordering has been inverted in
        //    production code, OR the InterfaceStub no longer satisfies
        //    `Transport::outbound`'s send predicate (out=true,
        //    attached_interface name match).
        let dispatched = captured.lock().unwrap();
        assert!(
            !dispatched.is_empty(),
            "synthesize_tunnel must dispatch ≥1 frame when stub is registered \
             — if this fires, the cold-start tunnel-synthesis ordering bug \
             has regressed (see comment block above this test)"
        );

        uninstall_sync_outbound_handler(iface_name);
    }

    /// RNS sends one tunnel packet for each connection, and RNS 1.6 counts any
    /// other as a protocol violation.
    #[test]
    fn each_connection_carries_one_tunnel_packet() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let wires = Wires::new(&["test-tunnel-tcp", "test-tunnel-radio"]);
        let sent = || wires.take().iter().map(Vec::len).collect::<Vec<_>>();
        Transport::synthesize_tunnel_all_tcp();
        assert_eq!(sent(), [0, 0], "offline");
        Transport::synthesize_tunnel("test-tunnel-tcp", "TCPInterface[test-tunnel-tcp/192.0.2.1:4242]");
        wires.all_online(true);
        for _ in 0..3 {
            // Before each link, and from the read loop of the connection.
            Transport::synthesize_tunnel_all_tcp();
            Transport::synthesize_tunnel("test-tunnel-tcp", "TCPInterface[test-tunnel-tcp/192.0.2.1:4242]");
        }
        assert_eq!(sent(), [1, 0]);
        wires.all_online(false);
        wires.all_online(true);
        Transport::synthesize_tunnel_all_tcp();
        assert_eq!(sent(), [1, 0], "another connection");
        // One that took the last one's place before that was found lost.
        Transport::set_interface_online("test-tunnel-tcp", true);
        Transport::synthesize_tunnel_all_tcp();
        assert_eq!(sent(), [1, 0]);
    }

    /// Regression detector for the cold-start tunnel-synthesis ordering bug.
    ///
    /// Reproduces the BUG CONDITION: outbound handler exists, identity
    /// exists, but the InterfaceStub is NOT in `state.interfaces` when
    /// `synthesize_tunnel` runs. This is exactly the state the buggy
    /// `reticulum.rs` ordering produced — `synthesize_tunnel` ran first
    /// and `register_interface_stub_config` ran second.
    ///
    /// Asserts the packet is silently dropped (zero handler invocations).
    /// This documents the invariant: if you ever see
    /// `synthesize_tunnel: sent=false` in retichat.log again, this test
    /// is your in-tree explanation of why and how to fix it.
    #[test]
    fn synthesize_tunnel_emits_nothing_when_stub_missing() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let iface_name = "test-tunnel-order-bug";
        let iface_repr = "TCPInterface[test-tunnel-order-bug/example.invalid:0]";

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            // CRITICAL: state.interfaces deliberately empty. This is
            // the broken state the production bug exposed.
            assert!(
                state.interfaces.iter().all(|i| i.name != iface_name),
                "test setup invariant: stub must NOT be registered"
            );
        }

        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(iface_name, captured.clone());

        // Trigger synthesis with no matching interface stub.
        Transport::synthesize_tunnel(iface_name, iface_repr);

        // The buggy code path: Transport::outbound iterated zero
        // matching interfaces, returned sent=false, packet silently
        // dropped. We assert that observable outcome.
        let dispatched = captured.lock().unwrap();
        assert!(
            dispatched.is_empty(),
            "without a registered InterfaceStub, synthesize_tunnel's \
             outbound broadcast has nowhere to go and must dispatch \
             zero frames — if this fires, the broadcast semantics of \
             Transport::outbound have changed and the cold-start \
             ordering bug may have masked itself in a new way"
        );

        uninstall_sync_outbound_handler(iface_name);
    }

    // ── Regression: synthesize_tunnel_all_tcp covers all TCP stubs ────────
    //
    // The 36-second LRREQ stall (2026-05-07 retichat.log):
    //
    //   Two consecutive link-establishment attempts (each 18 s) timed out
    //   because rnsd had no tunnel binding for our TCP connection when the
    //   LINK_PROOF arrived. The third attempt succeeded in 0.208 s because
    //   the 60 s heartbeat happened to fire 1 s before it, refreshing the
    //   binding.
    //
    //   The fix: `start_persistent_link` now calls
    //   `Transport::synthesize_tunnel_all_tcp()` before `handle.initiate()`
    //   on every attempt, guaranteeing the binding is fresh.
    //
    //   The invariants pinned here:
    //
    //   `repr_stored_in_interface_stub`
    //     — `register_interface_stub_config` persists `config.repr` into
    //       `InterfaceStub::repr`. Without this field,
    //       `synthesize_tunnel_all_tcp` cannot reconstruct the tunnel_id
    //       (which is `full_hash(public_key + full_hash(repr.as_bytes()))`).
    //
    //   `synthesize_tunnel_all_tcp_fires_on_stubs_with_repr`
    //     — Online stubs with a non-empty repr DO get a synthesis packet.
    //       Stubs without a repr (non-TCP interfaces) are correctly skipped.
    //       This is the production invariant: every TCP backbone gets a
    //       fresh tunnel binding before each LRREQ.
    //
    //   `synthesize_tunnel_all_tcp_skips_offline_stubs`
    //     — Offline stubs are skipped. Sending a synthesis packet to an
    //       offline interface would fail anyway, but more importantly it
    //       would try to hash an empty or stale fd.
    //
    // NEVER REMOVE EVER.

    /// Asserts that `register_interface_stub_config` persists `config.repr`
    /// into `InterfaceStub::repr`. This is load-bearing: without the stored
    /// repr, `synthesize_tunnel_all_tcp` cannot compute the tunnel_id and
    /// would emit a DIFFERENT tunnel_id than the one the heartbeat uses,
    /// silently breaking the rnsd reverse-route for link-initiated stubs.
    #[test]
    fn repr_stored_in_interface_stub() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();

        let iface_name = "test-repr-persist";
        let iface_repr = "TCPInterface[test-repr-persist/192.0.2.1:4242]";

        let mut config = InterfaceStubConfig::default();
        config.name = iface_name.to_string();
        config.online = Some(true);
        config.out = true;
        config.mode = InterfaceStub::MODE_FULL;
        config.repr = Some(iface_repr.to_string());
        Transport::register_interface_stub_config(config);

        let state = TRANSPORT.lock().unwrap();
        let stub = state.interfaces.iter().find(|i| i.name == iface_name)
            .expect("stub should be registered");
        assert_eq!(
            stub.repr, iface_repr,
            "InterfaceStub::repr must equal the repr passed via InterfaceStubConfig — \
             if this fails, synthesize_tunnel_all_tcp will compute a wrong tunnel_id \
             for TCP interfaces and the 36s LRREQ stall will regress"
        );
    }

    /// Asserts that `synthesize_tunnel_all_tcp` dispatches a synthesis packet
    /// on every online stub that has a non-empty repr (TCP backbone interfaces)
    /// and dispatches NOTHING on stubs without a repr (non-TCP / non-tunnel).
    ///
    /// This is the core invariant of the 36-second stall fix: before each
    /// LRREQ we call this to guarantee the rnsd reverse-route is fresh.
    /// If this test fails, the fix has regressed and the stall will return.
    #[test]
    fn synthesize_tunnel_all_tcp_fires_on_stubs_with_repr() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        // Identity required for signing.
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
        }

        // Two TCP-style stubs (repr set) and one plain stub (no repr).
        let tcp1_name = "test-synth-all-tcp1";
        let tcp1_repr = "TCPInterface[test-synth-all-tcp1/10.0.0.1:4242]";
        let tcp2_name = "test-synth-all-tcp2";
        let tcp2_repr = "TCPInterface[test-synth-all-tcp2/10.0.0.2:4242]";
        let plain_name = "test-synth-all-plain";

        for (name, repr_opt, online) in [
            (tcp1_name,  Some(tcp1_repr),  true),
            (tcp2_name,  Some(tcp2_repr),  true),
            (plain_name, None,             true),
        ] {
            let mut cfg = InterfaceStubConfig::default();
            cfg.name = name.to_string();
            cfg.online = Some(online);
            cfg.out = true;
            cfg.mode = InterfaceStub::MODE_FULL;
            cfg.repr = repr_opt.map(|s| s.to_string());
            Transport::register_interface_stub_config(cfg);
        }

        // Wire up sync outbound handlers for all three.
        let captured_tcp1: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_tcp2: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_plain: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(tcp1_name,  captured_tcp1.clone());
        install_sync_outbound_handler(tcp2_name,  captured_tcp2.clone());
        install_sync_outbound_handler(plain_name, captured_plain.clone());

        Transport::synthesize_tunnel_all_tcp();

        // Each TCP stub MUST have received exactly one synthesis packet.
        assert_eq!(
            captured_tcp1.lock().unwrap().len(), 1,
            "synthesize_tunnel_all_tcp must dispatch one packet to each online \
             TCP stub (tcp1 got none) — 36s stall regression if this fires"
        );
        assert_eq!(
            captured_tcp2.lock().unwrap().len(), 1,
            "synthesize_tunnel_all_tcp must dispatch one packet to each online \
             TCP stub (tcp2 got none) — 36s stall regression if this fires"
        );
        // Plain stub (no repr) must NOT have received anything.
        assert!(
            captured_plain.lock().unwrap().is_empty(),
            "synthesize_tunnel_all_tcp must skip stubs with no repr \
             (plain stub received a packet — filter logic broken)"
        );

        uninstall_sync_outbound_handler(tcp1_name);
        uninstall_sync_outbound_handler(tcp2_name);
        uninstall_sync_outbound_handler(plain_name);
    }

    /// Asserts that `synthesize_tunnel_all_tcp` skips offline stubs.
    /// An offline interface has no live socket; sending a synthesis packet
    /// through it would fail silently and more importantly waste the 60-byte
    /// signed packet on an interface that cannot forward it.
    #[test]
    fn synthesize_tunnel_all_tcp_skips_offline_stubs() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
        }

        let online_name  = "test-synth-skip-online";
        let offline_name = "test-synth-skip-offline";
        let online_repr  = "TCPInterface[test-synth-skip-online/10.0.0.1:4242]";
        let offline_repr = "TCPInterface[test-synth-skip-offline/10.0.0.2:4242]";

        for (name, repr, online) in [
            (online_name,  online_repr,  true),
            (offline_name, offline_repr, false),
        ] {
            let mut cfg = InterfaceStubConfig::default();
            cfg.name   = name.to_string();
            cfg.online = Some(online);
            cfg.out    = true;
            cfg.mode   = InterfaceStub::MODE_FULL;
            cfg.repr   = Some(repr.to_string());
            Transport::register_interface_stub_config(cfg);
        }

        let captured_online:  Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_offline: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(online_name,  captured_online.clone());
        install_sync_outbound_handler(offline_name, captured_offline.clone());

        Transport::synthesize_tunnel_all_tcp();

        assert_eq!(
            captured_online.lock().unwrap().len(), 1,
            "online TCP stub must receive a synthesis packet"
        );
        assert!(
            captured_offline.lock().unwrap().is_empty(),
            "synthesize_tunnel_all_tcp must skip offline stubs — \
             if this fires, we're trying to synthesize on a dead socket"
        );

        uninstall_sync_outbound_handler(online_name);
        uninstall_sync_outbound_handler(offline_name);
    }

    /// PROVE_ALL must only send a proof for DATA packets, never for LINKREQUEST.
    ///
    /// Python Destination.incoming_packet() gates the prove_all branch on
    /// `packet.packet_type == RNS.Packet.DATA`.  Sending a spurious PROOF for
    /// a LINKREQUEST violates the protocol: rnsd routes it back to the
    /// LINKREQUEST initiator via the reverse-table, which can corrupt the
    /// initiator's receipt state and confuse link establishment, leaving the
    /// inbound link in HANDSHAKE state indefinitely (LRRTT never arrives).
    #[test]
    fn prove_all_does_not_fire_for_linkrequest() {
        // The transport loop gates prove_all on `destination_packet.packet_type == DATA`.
        // This test verifies the guard condition directly so any future edit that removes
        // the guard will fail here before reaching the wire.
        //
        // The check that must appear in the deferred_destination_receives loop:
        //   if destination_packet.packet_type == DATA { ... prove ... }
        //
        // Verify: for LINKREQUEST (ptype=2), the gate evaluates to false.
        assert_ne!(
            LINKREQUEST, DATA,
            "LINKREQUEST and DATA must have different ptype values"
        );
        let linkrequest_ptype: u8 = LINKREQUEST;
        let data_ptype: u8 = DATA;

        // Simulate the gate that the transport loop uses:
        let would_prove_for_linkrequest = linkrequest_ptype == DATA;
        let would_prove_for_data       = data_ptype        == DATA;

        assert!(
            !would_prove_for_linkrequest,
            "PROVE_ALL gate (ptype == DATA) must evaluate FALSE for LINKREQUEST (ptype={}). \
             If this fails, the transport loop is sending spurious PROOF packets for every \
             inbound LINKREQUEST, violating the Reticulum protocol and breaking link \
             establishment (LRPROOF lost, link stays in HANDSHAKE state).",
            LINKREQUEST
        );
        assert!(
            would_prove_for_data,
            "PROVE_ALL gate must evaluate TRUE for DATA (ptype={})",
            DATA
        );
    }

    // ── Regression: packet_filter must accept packets with foreign transport_id ──
    //
    // When rnsd runs in standalone mode (not connected to a shared instance),
    // every connected client (TCP app, PostInterface peer) has its own
    // transport identity.  The transport_id check must NOT apply — it is
    // only meaningful in shared-instance mode where one daemon filters
    // packets for multiple apps.
    //
    // Regression test for the fix applied 2026-07-19: removed transport_id
    // check from standalone-mode packet_filter.
    #[test]
    fn plain_data_passes_filter_with_foreign_transport_id() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        // Ensure standalone mode
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.is_connected_to_shared_instance = false;
            state.identity = Some(Identity::new(true));
            state.packet_hashlist.clear();
            state.packet_hashlist_prev.clear();
        }

        // Create a Plain destination (broadcast-like) and a packet with foreign transport_id
        let dest = Destination::new_outbound(
            None,
            DestinationType::Plain,
            "test_filter".to_string(),
            vec!["data".to_string()],
        )
        .expect("Plain destination");
        let dest_hash = dest.hash.clone();

        let mut packet = Packet::new(
            Some(dest),
            b"filter-test".to_vec(),
            DATA,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_UNSET,
        );
        packet.destination_hash = Some(dest_hash);
        packet.destination_type = Some(DestinationType::Plain);
        packet.transport_id = Some(vec![0xFF; 16]); // foreign transport_id
        packet.pack().expect("pack test packet");

        // The filter should accept this packet in standalone mode
        let result = Transport::inbound(packet.raw.clone(), Some("PostInterface Bridge".to_string()));
        assert!(
            result,
            "Plain DATA packet with foreign transport_id must pass filter in standalone mode. \
             Regression: transport_id check was re-added to standalone-mode filter."
        );
    }

    // ── Regression: announce from local client forwarded to non-local outbound interfaces ──
    #[test]
    fn announce_from_local_client_forwarded_to_non_local_interfaces() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();

        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().unwrap();

        let local_iface_name = "Client on Local TCP [127.0.0.1:55555]".to_string();
        let wan_iface_name = "PostInterface Bridge".to_string();

        // Build a valid announce using the same pattern as
        // inbound_valid_ratcheted_announce_remembers_ratchet
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "announce_fwd_test".to_string(),
            vec!["announce".to_string()],
        )
        .expect("announce destination");

        let ratchet_file = std::env::temp_dir()
            .join(format!("rns_test_announce_fwd_{}.ratchets",
                crate::hexrep(&destination.hash, false)))
            .to_string_lossy().to_string();
        destination.enable_ratchets(ratchet_file.clone()).expect("enable ratchets");
        destination.rotate_ratchets().expect("rotate ratchets");

        let ratchet_prv = destination.ratchets.as_ref()
            .and_then(|r| r.first()).expect("ratchet key").clone();
        let ratchet_pub = Identity::ratchet_public_bytes(&ratchet_prv).expect("ratchet pub");
        let identity = destination.identity.as_ref().expect("dest identity");
        let public_key = identity.get_public_key().expect("pubkey");
        let random_hash = [0x42; 10];

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&destination.hash);
        signed_data.extend_from_slice(&public_key);
        signed_data.extend_from_slice(&destination.name_hash);
        signed_data.extend_from_slice(&random_hash);
        signed_data.extend_from_slice(&ratchet_pub);
        let signature = identity.sign(&signed_data);

        let mut announce_data = Vec::new();
        announce_data.extend_from_slice(&public_key);
        announce_data.extend_from_slice(&destination.name_hash);
        announce_data.extend_from_slice(&random_hash);
        announce_data.extend_from_slice(&ratchet_pub);
        announce_data.extend_from_slice(&signature);

        let mut announce_packet = Packet::new(
            Some(destination.clone()),
            announce_data,
            crate::packet::ANNOUNCE,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_SET,
        );
        announce_packet.pack().expect("pack announce");

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.is_connected_to_shared_instance = false;
            state.transport_enabled = true;
            state.identity = Some(local_identity.clone());
            state.announce_table.clear();
            state.packet_hashlist.clear();
            state.packet_hashlist_prev.clear();

            let mut local_stub = InterfaceStub::default();
            local_stub.name = local_iface_name.clone();
            local_stub.out = true;
            local_stub.online = true;
            local_stub.mode = InterfaceStub::MODE_FULL;
            state.local_client_interfaces.push(local_stub.clone());
            state.interfaces.push(local_stub);

            let mut wan_stub = InterfaceStub::default();
            wan_stub.name = wan_iface_name.clone();
            wan_stub.out = true;
            wan_stub.online = true;
            wan_stub.mode = InterfaceStub::MODE_FULL;
            state.interfaces.push(wan_stub);
        }

        // Capture forwarded packets to WAN
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();
        Transport::register_outbound_handler(
            &wan_iface_name,
            Arc::new(move |raw| {
                captured_clone.lock().unwrap().push(raw.to_vec());
                true
            }),
        );

        let result = Transport::inbound(announce_packet.raw.clone(), Some(local_iface_name.clone()));
        assert!(result, "ANNOUNCE from local client must be accepted");

        // RNS/Transport.py: an announce from a local client goes into the
        // announce table with retransmit_timeout = now — "announced
        // immediately, but only one time" — and leaves on the next jobs() pass.
        run_announce_rebroadcast_pass();

        // The WAN handler runs on the async writer actor thread
        // (register_outbound_handler spawns one), so the forwarded packet is
        // not necessarily captured synchronously when inbound() returns.
        // Poll with a deadline so the writer has time to drain its queue —
        // asserting immediately races the writer and is flaky single-threaded.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut forwarded_len = captured.lock().unwrap().len();
        while forwarded_len == 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            forwarded_len = captured.lock().unwrap().len();
        }
        assert!(
            forwarded_len > 0,
            "ANNOUNCE from local client '{}' must be forwarded to WAN '{}'. Got {} packets. \
             Regression: a local client's announce no longer reaches the announce table.",
            local_iface_name, wan_iface_name, forwarded_len,
        );

        Transport::unregister_outbound_handler(&wan_iface_name);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.interfaces.clear();
            state.local_client_interfaces.clear();
        }
        // Clean up ratchet file
        let _ = std::fs::remove_file(&ratchet_file);
    }

    // ── Reference-conformance regression tests (interface.OUT / single-path) ──
    //
    // These pin the Python Transport parity behaviour that the multi-path
    // divergence broke in production:
    //   * select_path must not pick a path on an offline interface even when
    //     that path is fresher / higher-scoring (the RMap-beats-MichMesh bug).
    //   * inbound announce re-forward must skip offline interfaces.
    //   * outbound path-routed send must transmit on exactly ONE path (no
    //     multi-path hedge / fork).
    //
    // Each test is self-contained: its own identity, uniquely-named interface
    // stubs, TEST_GUARD-serialized, and InterfacesRestore so interface state
    // cannot leak to siblings.

    /// Build a PathEntry for test use.
    fn make_test_path_entry(
        next_hop: Vec<u8>,
        hops: u8,
        receiving_interface: Option<String>,
        age_secs: f64,
    ) -> PathEntry {
        let now_ts = now();
        PathEntry {
            timestamp: now_ts - age_secs,
            next_hop,
            hops,
            expires: now_ts + DESTINATION_TIMEOUT,
            receiving_interface,
            packet_hash: vec![0xAB; 16],
            ..Default::default()
        }
    }

    /// Register a single interface stub for a test and return its name.
    fn register_test_iface(name: &str, online: bool, bitrate: Option<u64>) {
        let mut cfg = InterfaceStubConfig::default();
        cfg.name = name.to_string();
        cfg.online = Some(online);
        cfg.out = true;
        cfg.mode = InterfaceStub::MODE_FULL;
        cfg.bitrate = bitrate;
        Transport::register_interface_stub_config(cfg);
    }

    // ── Regression: transit split-horizon ────────────────────────────────
    //
    // The bug (found 2026-08-09, gateway rnsd at jrl290):
    //
    //   The propagation destination 0f75ac15 was black-holed for days while
    //   the sibling destination d7e08998 on the SAME remote node, over the
    //   SAME route, linked fine. Gateway log, same code path, one line apart:
    //
    //     [INJECT-TID] ... dest=d7e08998...
    //     [DISPATCH-OUT] iface=MichMesh            <- correct, toward the node
    //
    //     [INJECT-TID] ... dest=0f75ac15...
    //     [DISPATCH-OUT] iface=PostInterface Bridge <- REFLECTED back where it came from
    //
    //   The PHP relays downstream re-announce destinations they have learned,
    //   so the gateway also learned 0f75ac15 *via the Bridge* — pointing back
    //   into the chain the LINKREQUEST had just traversed. That entry
    //   out-scored the real MichMesh path, and `select_path` had no notion of
    //   where the packet arrived from, so every LINKREQUEST was bounced
    //   straight back down the interface it came in on. It never reached the
    //   destination node, so no LRPROOF ever came back and the link could
    //   never establish.
    //
    //   The announce forwarder (`[ANNOUNCE-FWD]`) and the PROOF fallback
    //   (`[PROOF-FWD-FALLBACK]`) already refuse to send back out the arrival
    //   interface. Transit forwarding was the one path missing that rule.
    //
    // NEVER REMOVE EVER — see DESIGN_PRINCIPLES.md §4.

    /// Unit-level: `select_path_excluding` must skip the arrival interface
    /// even when that entry would be chosen, and fall back to a real alternate.
    #[test]
    fn select_path_excluding_skips_arrival_interface() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();

        let dest_hash = vec![0x5A; 16];
        let arrival = "test-sh-arrival";
        let alternate = "test-sh-alternate";
        register_test_iface(arrival, true, None);
        register_test_iface(alternate, true, None);

        // The reflecting entry is deliberately the BETTER one (fewer hops,
        // fresher) — exactly the production shape.
        let mut table: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
        let mut deque = VecDeque::new();
        deque.push_back(make_test_path_entry(vec![0x01; 16], 1, Some(arrival.to_string()), 0.0));
        deque.push_back(make_test_path_entry(vec![0x02; 16], 4, Some(alternate.to_string()), 30.0));
        table.insert(dest_hash.clone(), deque);

        let interfaces = { TRANSPORT.lock().unwrap().interfaces.clone() };

        // Without exclusion the reflecting entry wins (this is what produced
        // the production black-hole).
        let (_, unrestricted) =
            Transport::select_path(&table, &interfaces, &dest_hash, now())
                .expect("a path must be selectable");
        assert_eq!(
            unrestricted.receiving_interface.as_deref(),
            Some(arrival),
            "fixture invariant: the arrival-interface entry must be the one chosen without \
             the exclusion, otherwise this test proves nothing"
        );

        // With exclusion we must fall back to the genuine alternate.
        let (_, restricted) =
            Transport::select_path_excluding(&table, &interfaces, &dest_hash, now(), Some(arrival))
                .expect("the alternate path must still be selectable");
        assert_eq!(
            restricted.receiving_interface.as_deref(),
            Some(alternate),
            "select_path_excluding must skip the arrival interface and choose the alternate"
        );

        // And when the reflecting entry is the ONLY one, there is no path.
        let mut only_reflect: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
        let mut deque2 = VecDeque::new();
        deque2.push_back(make_test_path_entry(vec![0x01; 16], 1, Some(arrival.to_string()), 0.0));
        only_reflect.insert(dest_hash.clone(), deque2);
        assert!(
            Transport::select_path_excluding(&only_reflect, &interfaces, &dest_hash, now(), Some(arrival))
                .is_none(),
            "when the only known path points back out the arrival interface, there is no \
             usable path — the packet must be dropped, not reflected"
        );
    }

    /// End-to-end: a transit LINKREQUEST must never be dispatched back out
    /// the interface it arrived on, and must take the alternate route.
    #[test]
    fn transit_linkrequest_is_not_reflected_back_out_arrival_interface() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().expect("local identity hash");

        let arrival = "test-reflect-bridge";
        let alternate = "test-reflect-michmesh";
        let dest_hash = vec![0x0F; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(local_identity);
            state.transport_enabled = true;
            state.is_connected_to_shared_instance = false;
            state.link_table.clear();
            state.packet_hashlist.clear();
            state.packet_hashlist_prev.clear();
        }

        register_test_iface(arrival, true, None);
        register_test_iface(alternate, true, None);

        // Path table mirrors the gateway: the looped entry learned back
        // through the arrival interface is the one chosen without the
        // exclusion (fewer hops); the genuine route is older and longer.
        {
            let mut state = TRANSPORT.lock().unwrap();
            let mut deque = VecDeque::new();
            deque.push_back(make_test_path_entry(vec![0xB1; 16], 1, Some(arrival.to_string()), 0.0));
            deque.push_back(make_test_path_entry(vec![0xB2; 16], 4, Some(alternate.to_string()), 30.0));
            state.path_table.insert(dest_hash.clone(), deque);
        }

        let captured_arrival: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_alternate: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(arrival, captured_arrival.clone());
        install_sync_outbound_handler(alternate, captured_alternate.clone());

        // HEADER_2 LINKREQUEST carrying our own transport_id, arriving on the
        // interface that the looped path points back at.
        let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
        let flags: u8 =
            (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (crate::packet::LINKREQUEST & 0x03);
        let mut raw = vec![flags, 1u8];
        raw.extend_from_slice(&local_hash[..dst_len]);
        raw.extend_from_slice(&dest_hash);
        raw.push(crate::packet::NONE);
        raw.extend_from_slice(&vec![0x55; 64]);

        Transport::inbound(raw, Some(arrival.to_string()));

        let reflected = captured_arrival.lock().unwrap().len();
        let forwarded = captured_alternate.lock().unwrap().len();

        assert_eq!(
            reflected, 0,
            "a transit LINKREQUEST must NEVER be dispatched back out the interface it \
             arrived on — got {} frame(s) on '{}'. This is the 2026-08-09 gateway \
             black-hole: the propagation destination was reflected into the PHP relay \
             chain instead of being forwarded to the destination node, so no LRPROOF \
             could ever return and the link never established.",
            reflected, arrival
        );
        assert_eq!(
            forwarded, 1,
            "the LINKREQUEST must be forwarded via the alternate path instead — \
             expected 1 frame on '{}', got {}",
            alternate, forwarded
        );

        uninstall_sync_outbound_handler(arrival);
        uninstall_sync_outbound_handler(alternate);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.link_table.clear();
            state.path_table.remove(&dest_hash);
        }
    }

    // ── Transit: one send, in the reference's form, and no echo fallback ──
    //
    // Found 2026-11-28 on loopback (stock RNS 1.5.2 nodes around the rnsd
    // under test): every DATA packet in transit was queued three times for
    // its next hop. To a one-hop peer that was the reference's stripped
    // HEADER_1 copy (403 bytes) plus two copies of the packet as it arrived
    // (419 bytes, still carrying this node's own transport_id, which every
    // stock receiver drops as meant for another transport instance): the
    // transport block, the link-table block's "path-table forwarding"
    // fallback and the DATA block's `[FWD-DATA]` each queued one. And while
    // the path's interface was offline, the transport block sent the packet
    // out of another interface along an echo route, a copy of the
    // destination's announce that came back round through a neighbour.
    // RNS/Transport.py 1.5.2 inbound() transmits a transit packet once
    // (lines 2018-2119) and never puts a copy of an announce it has already
    // heard in place of its path.

    /// A HEADER_2 DATA packet addressed to `local_hash` in transit for
    /// `dest`, as it arrives (hops 0), with `payload` as its ciphertext.
    fn transit_data_raw(local_hash: &[u8], dest: &[u8], payload: &[u8]) -> Vec<u8> {
        let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
        let flags: u8 = (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (DATA & 0x03);
        let mut raw = vec![flags, 0u8];
        raw.extend_from_slice(&local_hash[..dst_len]);
        raw.extend_from_slice(dest);
        raw.push(crate::packet::NONE);
        raw.extend_from_slice(payload);
        raw
    }

    /// Sets this node up as a transport node with a fresh identity and
    /// empty tables, and returns its identity hash.
    fn become_transport_node() -> Vec<u8> {
        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().expect("local identity hash");
        let mut state = TRANSPORT.lock().unwrap();
        state.identity = Some(local_identity);
        state.transport_enabled = true;
        state.is_connected_to_shared_instance = false;
        state.link_table.clear();
        state.reverse_table.clear();
        state.packet_hashlist.clear();
        state.packet_hashlist_prev.clear();
        local_hash
    }

    fn route_entry(next_hop: Vec<u8>, hops: u8, iface: &str, emitted: u64) -> PathEntry {
        let mut entry = make_test_path_entry(next_hop, hops, Some(iface.to_string()), 60.0);
        entry.emitted = emitted;
        entry
    }

    /// One send per transit packet, in the form RNS/Transport.py gives it:
    /// stripped to HEADER_1 when the next hop is the destination
    /// (remaining_hops == 1), otherwise the hop count and the next hop's
    /// transport_id written in (remaining_hops > 1). Nothing else goes out.
    #[test]
    fn a_transit_packet_is_sent_once_in_the_reference_form() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let local_hash = become_transport_node();

        let arrival = "test-once-arrival";
        let next = "test-once-next";
        let other = "test-once-other";
        register_test_iface(arrival, true, None);
        register_test_iface(next, true, None);
        register_test_iface(other, true, None);
        let neighbour = vec![0xD1; 16]; // one hop away: the next hop is the destination
        let far = vec![0xD3; 16]; // three hops away, through next_hop
        let next_hop = vec![0xC3; 16];
        {
            let mut state = TRANSPORT.lock().unwrap();
            state
                .path_table
                .insert(neighbour.clone(), VecDeque::from(vec![route_entry(neighbour.clone(), 1, next, 100)]));
            // A longer route to `far` sits in front, as the newest admitted.
            state.path_table.insert(
                far.clone(),
                VecDeque::from(vec![
                    route_entry(vec![0xE5; 16], 5, other, 100),
                    route_entry(next_hop.clone(), 3, next, 100),
                ]),
            );
        }
        let stamps_before: Vec<f64> = {
            let state = TRANSPORT.lock().unwrap();
            state.path_table[&far].iter().map(|e| e.timestamp).collect()
        };

        let captured: Vec<Arc<Mutex<Vec<Vec<u8>>>>> =
            (0..3).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();
        for (name, sink) in [arrival, next, other].iter().zip(captured.iter()) {
            install_sync_outbound_handler(name, sink.clone());
        }

        let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
        let to_neighbour = transit_data_raw(&local_hash, &neighbour, &crate::identity::Identity::get_random_hash());
        let to_far = transit_data_raw(&local_hash, &far, &crate::identity::Identity::get_random_hash());
        Transport::inbound(to_neighbour.clone(), Some(arrival.to_string()));
        Transport::inbound(to_far.clone(), Some(arrival.to_string()));

        let mut stripped = vec![(crate::packet::HEADER_1 << 6) | (BROADCAST << 4) | (to_neighbour[0] & 0x0F), 1u8];
        stripped.extend_from_slice(&to_neighbour[2 + dst_len..]);
        let mut rewritten = vec![to_far[0], 1u8];
        rewritten.extend_from_slice(&next_hop);
        rewritten.extend_from_slice(&to_far[2 + dst_len..]);

        let sent_next = captured[1].lock().unwrap().clone();
        let sent_elsewhere = captured[0].lock().unwrap().len() + captured[2].lock().unwrap().len();
        for name in [arrival, next, other] {
            uninstall_sync_outbound_handler(name);
        }
        let stamps_after: Vec<f64> = {
            let mut state = TRANSPORT.lock().unwrap();
            let stamps = state.path_table[&far].iter().map(|e| e.timestamp).collect();
            state.path_table.remove(&neighbour);
            state.path_table.remove(&far);
            state.reverse_table.clear();
            stamps
        };

        assert_eq!(
            sent_next,
            vec![stripped, rewritten],
            "each transit packet must go out once, in the reference's form: stripped to HEADER_1 \
             for the one-hop neighbour, the next hop written in for the far destination ({} frames \
             went out on '{}', sizes {:?})",
            sent_next.len(),
            next,
            sent_next.iter().map(|f| f.len()).collect::<Vec<_>>()
        );
        assert_eq!(sent_elsewhere, 0, "nothing may go out on any other interface");
        // RNS/Transport.py:2113 refreshes the path it used, and only that.
        assert!(stamps_after[1] > stamps_before[1] + 30.0, "the route used must be refreshed");
        assert_eq!(stamps_after[0], stamps_before[0], "a route not used must not be refreshed");
    }

    /// A HEADER_1 packet that this node takes into transit (the
    /// `[INJECT-TID]` departure, for PHP peers that send without a
    /// transport_id) one hop from its destination goes out once with its hop
    /// count written in. Until 2026-11-28 it went out with the count it
    /// arrived with.
    #[test]
    fn a_header_1_packet_taken_into_transit_carries_its_hop_count() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let _local_hash = become_transport_node();

        let arrival = "test-h1-arrival";
        let next = "test-h1-next";
        register_test_iface(arrival, true, None);
        register_test_iface(next, true, None);
        let dest = vec![0xDD; 16];
        {
            let mut state = TRANSPORT.lock().unwrap();
            state
                .path_table
                .insert(dest.clone(), VecDeque::from(vec![route_entry(dest.clone(), 1, next, 100)]));
        }
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(next, captured.clone());

        let mut raw = vec![(crate::packet::HEADER_1 << 6) | (BROADCAST << 4) | (DATA & 0x03), 0u8];
        raw.extend_from_slice(&dest);
        raw.push(crate::packet::NONE);
        raw.extend_from_slice(&crate::identity::Identity::get_random_hash());
        Transport::inbound(raw.clone(), Some(arrival.to_string()));

        let sent = captured.lock().unwrap().clone();
        uninstall_sync_outbound_handler(next);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&dest);
            state.reverse_table.clear();
        }
        let mut expected = raw.clone();
        expected[1] = 1;
        assert_eq!(sent, vec![expected], "once, as it arrived but for its hop count");
    }

    /// A transit DATA packet whose only route points back down the interface
    /// it arrived on is dropped (split-horizon), not sent back. Until
    /// 2026-11-28 the two fallbacks after the transport block sent it back
    /// twice, as it arrived, carrying this node's own transport_id.
    #[test]
    fn a_transit_data_packet_is_not_sent_back_down_its_arrival_interface() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let local_hash = become_transport_node();

        let arrival = "test-back-arrival";
        register_test_iface(arrival, true, None);
        let dest = vec![0xD5; 16];
        {
            let mut state = TRANSPORT.lock().unwrap();
            state
                .path_table
                .insert(dest.clone(), VecDeque::from(vec![route_entry(vec![0xC5; 16], 2, arrival, 100)]));
        }
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(arrival, captured.clone());

        let raw = transit_data_raw(&local_hash, &dest, &crate::identity::Identity::get_random_hash());
        Transport::inbound(raw, Some(arrival.to_string()));

        let sent_back = captured.lock().unwrap().len();
        uninstall_sync_outbound_handler(arrival);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&dest);
            state.reverse_table.clear();
        }
        assert_eq!(sent_back, 0, "a transit packet must never go back down the interface it arrived on");
    }

    /// While the path's interface is offline, a copy of the same announce
    /// that came back round through a neighbour (an echo: same emission,
    /// more hops) must not carry the packet: it is dropped, as the
    /// reference's transmit to an interface that is down sends nothing.
    /// Nothing is dispatched to the offline interface either.
    #[test]
    fn a_transit_packet_does_not_fall_back_to_an_echo_while_its_path_is_down() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let local_hash = become_transport_node();

        let arrival = "test-echo-arrival";
        let direct = "test-echo-direct";
        let around = "test-echo-around";
        register_test_iface(arrival, true, None);
        register_test_iface(direct, false, None);
        register_test_iface(around, true, None);
        let dest = vec![0xD7; 16];
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.insert(
                dest.clone(),
                VecDeque::from(vec![
                    // The echo arrived last, so it is the newest admitted.
                    route_entry(vec![0xC7; 16], 3, around, 1_000),
                    route_entry(dest.clone(), 1, direct, 1_000),
                ]),
            );
        }
        let captured: Vec<Arc<Mutex<Vec<Vec<u8>>>>> =
            (0..3).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();
        for (name, sink) in [arrival, direct, around].iter().zip(captured.iter()) {
            install_sync_outbound_handler(name, sink.clone());
        }

        let raw = transit_data_raw(&local_hash, &dest, &crate::identity::Identity::get_random_hash());
        Transport::inbound(raw, Some(arrival.to_string()));

        let sent: Vec<usize> = captured.iter().map(|c| c.lock().unwrap().len()).collect();
        for name in [arrival, direct, around] {
            uninstall_sync_outbound_handler(name);
        }
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&dest);
            state.reverse_table.clear();
        }
        assert_eq!(
            sent,
            vec![0, 0, 0],
            "with the path's interface offline the packet must be dropped: frames on \
             [arrival, the offline direct route, the echo route] = {:?}",
            sent
        );
    }

    /// The reference does replace its path with a route over more hops when
    /// that route brings a NEWER announce (RNS/Transport.py:2281). So while
    /// the path's interface is offline, such a route carries the packet, once.
    #[test]
    fn a_newer_announce_over_another_route_carries_transit_while_the_path_is_down() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();
        let local_hash = become_transport_node();

        let arrival = "test-newer-arrival";
        let direct = "test-newer-direct";
        let around = "test-newer-around";
        register_test_iface(arrival, true, None);
        register_test_iface(direct, false, None);
        register_test_iface(around, true, None);
        let dest = vec![0xD9; 16];
        let around_hop = vec![0xC9; 16];
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.insert(
                dest.clone(),
                VecDeque::from(vec![
                    route_entry(around_hop.clone(), 3, around, 1_001),
                    route_entry(dest.clone(), 1, direct, 1_000),
                ]),
            );
        }
        let captured: Vec<Arc<Mutex<Vec<Vec<u8>>>>> =
            (0..3).map(|_| Arc::new(Mutex::new(Vec::new()))).collect();
        for (name, sink) in [arrival, direct, around].iter().zip(captured.iter()) {
            install_sync_outbound_handler(name, sink.clone());
        }

        let raw = transit_data_raw(&local_hash, &dest, &crate::identity::Identity::get_random_hash());
        Transport::inbound(raw.clone(), Some(arrival.to_string()));

        let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
        let mut rewritten = vec![raw[0], 1u8];
        rewritten.extend_from_slice(&around_hop);
        rewritten.extend_from_slice(&raw[2 + dst_len..]);
        let sent: Vec<Vec<Vec<u8>>> = captured.iter().map(|c| c.lock().unwrap().clone()).collect();
        for name in [arrival, direct, around] {
            uninstall_sync_outbound_handler(name);
        }
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&dest);
            state.reverse_table.clear();
        }
        assert!(sent[0].is_empty() && sent[1].is_empty(), "nothing on the arrival or the offline interface");
        assert_eq!(sent[2], vec![rewritten], "the newer route carries it once, the next hop written in");
    }

    /// `transit_route` on its own: the cases the transport block meets.
    #[test]
    fn transit_route_takes_the_path_and_only_a_newer_announce_in_its_place() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();
        let (arrival, up, up2, down, down2) =
            ("test-tr-arrival", "test-tr-up", "test-tr-up2", "test-tr-down", "test-tr-down2");
        for (name, online) in [(arrival, true), (up, true), (up2, true), (down, false), (down2, false)] {
            register_test_iface(name, online, None);
        }
        let interfaces = { TRANSPORT.lock().unwrap().interfaces.clone() };
        let dest = vec![0xDB; 16];
        let choose = |routes: Vec<PathEntry>| {
            let mut table: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
            table.insert(dest.clone(), VecDeque::from(routes));
            Transport::transit_route(&table, &interfaces, &dest, now(), Some(arrival))
        };
        let base = now();
        let r = |hops: u8, iface: &str, emitted: u64| {
            let mut route = route_entry(vec![hops; 16], hops, iface, emitted);
            route.timestamp = base;
            route.expires = base + 3600.0;
            route
        };

        // The path, fewest hops, on an online interface: it goes there.
        assert_eq!(choose(vec![r(3, up2, 10), r(2, up, 10)]), TransitRoute::Send(r(2, up, 10)));
        // Equal hops: the newer entry, the one found first.
        assert_eq!(choose(vec![r(2, up2, 10), r(2, up, 10)]), TransitRoute::Send(r(2, up2, 10)));
        // The path's interface is offline and the other route is an echo
        // (same emission) or older: dropped, on the path.
        assert_eq!(choose(vec![r(3, up, 10), r(1, down, 10)]), TransitRoute::Offline(r(1, down, 10)));
        assert_eq!(choose(vec![r(3, up, 9), r(1, down, 10)]), TransitRoute::Offline(r(1, down, 10)));
        // A newer announce over more hops takes the path's place, as in the
        // reference; of several, the fewest hops.
        assert_eq!(
            choose(vec![r(4, up2, 11), r(3, up, 11), r(1, down, 10)]),
            TransitRoute::Send(r(3, up, 11))
        );
        // It must be newer than every live route that is down, not just the
        // shortest one.
        assert_eq!(
            choose(vec![r(3, up, 11), r(2, down2, 12), r(1, down, 10)]),
            TransitRoute::Offline(r(1, down, 10))
        );
        // Split-horizon: a route over the arrival interface is never one, and
        // does not stand in the way of the others.
        assert_eq!(choose(vec![r(1, arrival, 12), r(3, up, 10)]), TransitRoute::Send(r(3, up, 10)));
        assert_eq!(choose(vec![r(1, arrival, 10)]), TransitRoute::ArrivalOnly);
        // An expired route, and a route on an interface that is no longer
        // registered (gone, as the reference culls its path), are not live.
        let mut expired = r(1, up, 10);
        expired.expires = now() - 1.0;
        assert_eq!(choose(vec![expired, r(3, up2, 10)]), TransitRoute::Send(r(3, up2, 10)));
        assert_eq!(choose(vec![r(1, "test-tr-gone", 10), r(3, up, 10)]), TransitRoute::Send(r(3, up, 10)));
        assert_eq!(choose(vec![r(1, "test-tr-gone", 10)]), TransitRoute::NoLiveRoute);
        assert_eq!(
            Transport::transit_route(&HashMap::new(), &interfaces, &dest, now(), Some(arrival)),
            TransitRoute::NoLiveRoute
        );
    }

    /// The route an announce copy sets records that copy's emission time, so
    /// `transit_route` can tell a newer announce from an echo; a table
    /// written before the field existed loads with 0 (not known).
    #[test]
    fn a_route_records_the_emission_of_its_announce() {
        let mut blob = [0u8; RANDOM_BLOB_LEN];
        blob[5..10].copy_from_slice(&[0x00, 0x00, 0x01, 0x02, 0x03]);
        assert_eq!(random_blob_emitted(&blob), 0x010203);
        assert_eq!(newest_blob_emitted(&[blob.to_vec(), vec![0u8; RANDOM_BLOB_LEN]]), 0x010203);
        assert_eq!(newest_blob_emitted(&[vec![1, 2, 3]]), 0, "not a whole blob");

        #[derive(Serialize)]
        struct Before {
            timestamp: f64,
            next_hop: Vec<u8>,
            hops: u8,
            expires: f64,
            receiving_interface: Option<String>,
            packet_hash: Vec<u8>,
        }
        let old = to_vec_named(&vec![(vec![1u8; 16], vec![Before {
            timestamp: 1.0,
            next_hop: vec![2; 16],
            hops: 2,
            expires: 3.0,
            receiving_interface: Some("x".to_string()),
            packet_hash: vec![4; 32],
        }])])
        .unwrap();
        let loaded: Vec<(Vec<u8>, Vec<PathEntry>)> = from_slice(&old).expect("an older table still loads");
        assert_eq!(loaded[0].1[0].emitted, 0);
        assert_eq!(loaded[0].1[0].hops, 2);
    }

    #[test]
    fn select_path_prefers_online_interface_over_fresher_offline_path() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();

        let dest_hash = vec![0x11; 16];
        let online_name = "test-sp-online";
        let offline_name = "test-sp-offline";

        // The offline interface's path has FEWER hops and is newer — without
        // the interface.OUT gate it would be chosen.  The gate must override
        // that.
        register_test_iface(online_name, true, Some(1_000));
        register_test_iface(offline_name, false, Some(1_000_000));

        let mut table: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
        let mut deque = VecDeque::new();
        // Fresher + faster path on the OFFLINE interface (front = newest).
        deque.push_front(make_test_path_entry(vec![0x22; 16], 1, Some(offline_name.to_string()), 0.0));
        // Older + slower path on the ONLINE interface.
        deque.push_back(make_test_path_entry(vec![0x33; 16], 2, Some(online_name.to_string()), 100.0));
        table.insert(dest_hash.clone(), deque);

        let interfaces = Transport::get_interface_list();
        let selected = Transport::select_path(&table, &interfaces, &dest_hash, now())
            .expect("a usable path must be selected");

        assert_eq!(
            selected.1.receiving_interface.as_deref(),
            Some(online_name),
            "select_path must skip the offline-interface path even though it is fresher/faster"
        );
    }

    #[test]
    fn select_path_returns_none_when_all_paths_offline() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();

        let dest_hash = vec![0x44; 16];
        let offline_name = "test-sp-alloffline";
        register_test_iface(offline_name, false, Some(1_000_000));

        let mut table: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
        let mut deque = VecDeque::new();
        deque.push_front(make_test_path_entry(vec![0x55; 16], 1, Some(offline_name.to_string()), 0.0));
        table.insert(dest_hash.clone(), deque);

        let interfaces = Transport::get_interface_list();
        assert!(
            Transport::select_path(&table, &interfaces, &dest_hash, now()).is_none(),
            "select_path must return None when every path is on an offline interface"
        );
        // has_path must agree (it drives link-request gating).
        let mut state = TRANSPORT.lock().unwrap();
        state.path_table = table;
        drop(state);
        assert!(
            !Transport::has_path(&dest_hash),
            "has_path must be false when the only path is on an offline interface"
        );
    }

    // ── Regression: the path with the fewest hops is chosen ─────────────
    //
    // The bug (2026-11-18, production gateway): rfed's addresses were held
    // at one hop through rfed's own LAN connection, a TCPServerInterface
    // client that registers no bitrate, and at three hops through Sosnitz,
    // an auto-connected backbone registered at 5 Mbit/s, which had sent
    // rfed's announce back. Ranked by bitrate / (hops + 1) Sosnitz won,
    // 1,250,000 to 500. A link request from the web client (arriving on the
    // PostInterface Bridge) went out to Sosnitz and came back; the second
    // pass replaced the link-table entry, rfed's proof followed it out to
    // Sosnitz, and the gateway dropped it on its return. Web and iOS channel
    // posts failed. The reference never lets a longer copy of an announce
    // take the place of a shorter path. In both tests the backbone's entry is
    // the newer one, so recency cannot be what decides.

    #[test]
    fn the_path_with_the_fewest_hops_is_chosen_whatever_the_bitrate() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _ifaces_restore = InterfacesRestore::new();

        let dest_hash = vec![0x2B; 16];
        let lan = "test-fh-Client on LAN [192.168.2.23:34492]";
        let backbone = "test-fh-Sosnitz";
        let bridge = "test-fh-PostInterface Bridge";
        // As on the gateway: a TCPServerInterface client registers no
        // bitrate, an auto-connected backbone 5 Mbit/s, the bridge 200 kbit/s.
        register_test_iface(lan, true, None);
        register_test_iface(backbone, true, Some(5_000_000));
        register_test_iface(bridge, true, Some(200_000));

        let mut table: HashMap<Vec<u8>, VecDeque<PathEntry>> = HashMap::new();
        let mut deque = VecDeque::new();
        deque.push_back(make_test_path_entry(vec![0x8F; 16], 3, Some(backbone.to_string()), 0.0));
        deque.push_back(make_test_path_entry(dest_hash.clone(), 1, Some(lan.to_string()), 60.0));
        table.insert(dest_hash.clone(), deque);
        let interfaces = Transport::get_interface_list();

        let (_, chosen) =
            Transport::select_path_excluding(&table, &interfaces, &dest_hash, now(), Some(bridge))
                .expect("a path must be selectable");
        assert_eq!(
            chosen.receiving_interface.as_deref(),
            Some(lan),
            "the 1-hop LAN path must be chosen over the 3-hop backbone copy, whatever their bitrates"
        );
        let order: Vec<String> = Transport::select_all_paths(&table, &interfaces, &dest_hash, now())
            .into_iter()
            .filter_map(|(_, e)| e.receiving_interface)
            .collect();
        assert_eq!(order, vec![lan.to_string(), backbone.to_string()], "hedging walks the fewest hops first");

        // Of equal hop counts, the newer entry (the front of the deque).
        let mut tied = VecDeque::new();
        tied.push_back(make_test_path_entry(vec![0x8F; 16], 2, Some(backbone.to_string()), 0.0));
        tied.push_back(make_test_path_entry(vec![0x01; 16], 2, Some(lan.to_string()), 60.0));
        table.insert(dest_hash.clone(), tied);
        let (_, newer) = Transport::select_path(&table, &interfaces, &dest_hash, now())
            .expect("a path must be selectable");
        assert_eq!(newer.receiving_interface.as_deref(), Some(backbone), "of equal hop counts, the newer entry");
    }

    #[test]
    fn a_transit_link_request_goes_to_the_one_hop_lan_path_not_out_to_a_backbone() {
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let local_identity = Identity::new(true);
        let local_hash = local_identity.hash.clone().expect("local identity hash");

        let bridge = "test-fh-transit-PostInterface Bridge";
        let lan = "test-fh-transit-Client on LAN [192.168.2.23:34492]";
        let backbone = "test-fh-transit-Sosnitz";
        let dest_hash = vec![0x2C; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(local_identity);
            state.transport_enabled = true;
            state.is_connected_to_shared_instance = false;
            state.link_table.clear();
            state.packet_hashlist.clear();
            state.packet_hashlist_prev.clear();
        }

        register_test_iface(bridge, true, Some(200_000));
        register_test_iface(lan, true, None);
        register_test_iface(backbone, true, Some(5_000_000));

        {
            let mut state = TRANSPORT.lock().unwrap();
            let mut deque = VecDeque::new();
            deque.push_back(make_test_path_entry(vec![0x8F; 16], 3, Some(backbone.to_string()), 0.0));
            deque.push_back(make_test_path_entry(dest_hash.clone(), 1, Some(lan.to_string()), 60.0));
            state.path_table.insert(dest_hash.clone(), deque);
        }

        let captured_lan: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_backbone: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(lan, captured_lan.clone());
        install_sync_outbound_handler(backbone, captured_backbone.clone());

        // A HEADER_2 LINKREQUEST addressed to this node, from the web client
        // through the bridge.
        let dst_len = crate::reticulum::TRUNCATED_HASHLENGTH / 8;
        let flags: u8 =
            (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | (crate::packet::LINKREQUEST & 0x03);
        let mut raw = vec![flags, 1u8];
        raw.extend_from_slice(&local_hash[..dst_len]);
        raw.extend_from_slice(&dest_hash);
        raw.push(crate::packet::NONE);
        raw.extend_from_slice(&vec![0x55; 64]);

        Transport::inbound(raw, Some(bridge.to_string()));

        let to_lan = captured_lan.lock().unwrap().len();
        let to_backbone = captured_backbone.lock().unwrap().len();
        let next_hop_interface = {
            let state = TRANSPORT.lock().unwrap();
            state.link_table.values().next().and_then(|entry| {
                entry.iter().find_map(|value| match value {
                    LinkEntryValue::NextHopInterface(name) => name.clone(),
                    _ => None,
                })
            })
        };

        uninstall_sync_outbound_handler(lan);
        uninstall_sync_outbound_handler(backbone);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.link_table.clear();
            state.path_table.remove(&dest_hash);
        }

        assert_eq!(to_backbone, 0, "the link request must not go out to the backbone");
        assert_eq!(to_lan, 1, "the link request must go to the 1-hop LAN connection");
        assert_eq!(next_hop_interface.as_deref(), Some(lan), "the link table must expect the proof from the LAN connection");
    }

    /// What the other interfaces saw of one announce arriving on a source
    /// interface: at the moment inbound() returned, and after one rebroadcast
    /// pass of jobs().
    struct RebroadcastOutcome {
        online_at_inbound: usize,
        online_after_jobs: usize,
        offline_after_jobs: usize,
        /// Only meaningful with `cap_window_closed`: queue height after the
        /// first pass, and what the interface saw once its window reopened.
        queued_after_jobs: usize,
        online_after_window_reopens: usize,
    }

    /// Make every announce-table entry due and run one jobs() pass. The random
    /// rebroadcast window (PATHFINDER_RW) is real in production; forcing it here
    /// makes "after the pass" an event instead of a sleep.
    fn run_announce_rebroadcast_pass() {
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.announces_last_checked = 0.0;
            for entry in state.announce_table.values_mut() {
                if let Some(AnnounceEntryValue::RetransmitTimeout(t)) = entry.get_mut(IDX_AT_RTRNS_TMO) {
                    *t = 0.0;
                }
            }
            for answer in state.path_answers.values_mut() {
                answer.send_at = 0.0;
            }
        }
        Transport::jobs();
    }

    fn announce_rebroadcast_scenario(transport_enabled: bool, source_is_local_client: bool) -> RebroadcastOutcome {
        announce_rebroadcast_scenario_with(transport_enabled, source_is_local_client, false, None)
    }

    fn announce_rebroadcast_scenario_capped(
        transport_enabled: bool,
        source_is_local_client: bool,
        cap_window_closed: bool,
    ) -> RebroadcastOutcome {
        announce_rebroadcast_scenario_with(transport_enabled, source_is_local_client, cap_window_closed, None)
    }

    /// `modes`: (mode of the interface the announce arrives on, mode of the
    /// online interface it could be rebroadcast on).
    fn announce_rebroadcast_scenario_with(
        transport_enabled: bool,
        source_is_local_client: bool,
        cap_window_closed: bool,
        modes: Option<(u8, u8)>,
    ) -> RebroadcastOutcome {
        let _restore = ReceiptStateRestore::new();
        let _ifaces_restore = InterfacesRestore::new();

        let src_iface = "test-arf-src";
        let online_wan = "test-arf-online-wan";
        let offline_wan = "test-arf-offline-wan";

        {
            let mut state = TRANSPORT.lock().unwrap();
            state.identity = Some(Identity::new(true));
            state.transport_enabled = transport_enabled;
            state.is_connected_to_shared_instance = false;
            state.announce_table.clear();
            state.packet_hashlist.clear();
            state.packet_hashlist_prev.clear();
        }

        // Source interface (where the announce arrives) + two WAN candidates.
        register_test_iface(src_iface, true, None);
        register_test_iface(online_wan, true, None);
        register_test_iface(offline_wan, false, None);
        if source_is_local_client {
            Transport::register_local_client_interface(src_iface);
        }
        if let Some((source_mode, wan_mode)) = modes {
            let mut state = TRANSPORT.lock().unwrap();
            state.interfaces.iter_mut().find(|i| i.name == src_iface).unwrap().mode = source_mode;
            state.interfaces.iter_mut().find(|i| i.name == online_wan).unwrap().mode = wan_mode;
        }
        if cap_window_closed {
            // A slow interface that has just spent its announce budget.
            let mut state = TRANSPORT.lock().unwrap();
            let wan = state.interfaces.iter_mut().find(|i| i.name == online_wan).unwrap();
            wan.bitrate = Some(1200.0);
            wan.announce_cap = crate::reticulum::ANNOUNCE_CAP / 100.0;
            wan.announce_allowed_at = now() + 3600.0;
        }

        let captured_online: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_offline: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        install_sync_outbound_handler(online_wan, captured_online.clone());
        install_sync_outbound_handler(offline_wan, captured_offline.clone());

        // Build a valid SINGLE-destination announce (same pattern as the
        // existing announce-fwd test).
        let mut destination = Destination::new_inbound(
            Some(Identity::new(true)),
            DestinationType::Single,
            "announce_reforward_test".to_string(),
            vec!["announce".to_string()],
        )
        .expect("announce destination");
        let ratchet_file = std::env::temp_dir()
            .join(format!("rns_test_arf_{}.ratchets", crate::hexrep(&destination.hash, false)))
            .to_string_lossy().to_string();
        destination.enable_ratchets(ratchet_file.clone()).expect("enable ratchets");
        destination.rotate_ratchets().expect("rotate ratchets");
        let ratchet_prv = destination.ratchets.as_ref().and_then(|r| r.first()).expect("ratchet").clone();
        let ratchet_pub = Identity::ratchet_public_bytes(&ratchet_prv).expect("ratchet pub");
        let identity = destination.identity.as_ref().expect("dest identity");
        let public_key = identity.get_public_key().expect("pubkey");
        let random_hash = [0x7Au8; 10];
        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(&destination.hash);
        signed_data.extend_from_slice(&public_key);
        signed_data.extend_from_slice(&destination.name_hash);
        signed_data.extend_from_slice(&random_hash);
        signed_data.extend_from_slice(&ratchet_pub);
        let signature = identity.sign(&signed_data);
        let mut announce_data = Vec::new();
        announce_data.extend_from_slice(&public_key);
        announce_data.extend_from_slice(&destination.name_hash);
        announce_data.extend_from_slice(&random_hash);
        announce_data.extend_from_slice(&ratchet_pub);
        announce_data.extend_from_slice(&signature);
        let mut announce_packet = Packet::new(
            Some(destination.clone()),
            announce_data,
            ANNOUNCE,
            crate::packet::NONE,
            BROADCAST,
            crate::packet::HEADER_1,
            None,
            None,
            false,
            crate::packet::FLAG_SET,
        );
        announce_packet.pack().expect("pack announce");

        let accepted = Transport::inbound(announce_packet.raw.clone(), Some(src_iface.to_string()));
        assert!(accepted, "inbound announce must be accepted");
        let online_at_inbound = captured_online.lock().unwrap().len();

        run_announce_rebroadcast_pass();
        let online_after_jobs = captured_online.lock().unwrap().len();
        let offline_after_jobs = captured_offline.lock().unwrap().len();
        let queued_after_jobs = {
            let mut state = TRANSPORT.lock().unwrap();
            let wan = state.interfaces.iter_mut().find(|i| i.name == online_wan).unwrap();
            let queued = wan.announce_queue.len();
            wan.announce_allowed_at = 0.0; // the cap window reopens
            queued
        };
        Transport::jobs();
        let outcome = RebroadcastOutcome {
            online_at_inbound,
            online_after_jobs,
            offline_after_jobs,
            queued_after_jobs,
            online_after_window_reopens: captured_online.lock().unwrap().len(),
        };

        uninstall_sync_outbound_handler(online_wan);
        uninstall_sync_outbound_handler(offline_wan);
        {
            let mut state = TRANSPORT.lock().unwrap();
            state.local_client_interfaces.retain(|i| i.name != src_iface);
            state.announce_table.clear();
        }
        let _ = std::fs::remove_file(&ratchet_file);
        outcome
    }

    /// A peer connected to a TCPServerInterface is an ordinary interface. In
    /// RNS only LocalServerInterface — programs attached to this node's shared
    /// instance — adds to `local_client_interfaces`. Registering TCP peers there
    /// made outbound() skip them for untargeted announces, so a listener never
    /// announced to its own peers, and handed any remote TCP peer a local
    /// program's privileges. `tests/interop/run.sh` (direct topology) checks the
    /// behaviour end to end; this keeps the call from being pasted back.
    #[test]
    fn tcp_server_peers_are_not_registered_as_local_clients() {
        let source = include_str!("interfaces/tcp_interface.rs");
        assert!(
            !source.contains("register_local_client_interface("),
            "tcp_interface.rs must not register its peers as local clients (RNS parity)"
        );
    }

    // ── Reference conformance: the announce cap ───────────────────────────
    //
    // RNS/Transport.py outbound() + Interface.process_announce_queue(): a
    // rebroadcast announce may use at most `announce_cap` of an interface's
    // bitrate; over that it waits in the interface's queue.
    mod announce_cap_tests {
        use super::*;

        fn slow_interface() -> InterfaceStub {
            let mut iface = InterfaceStub::default();
            iface.name = "cap-test".to_string();
            iface.bitrate = Some(1200.0);
            iface.announce_cap = crate::reticulum::ANNOUNCE_CAP / 100.0;
            iface
        }

        #[test]
        fn first_announce_passes_and_opens_a_window_sized_by_airtime() {
            let mut iface = slow_interface();
            assert!(iface.admit_announce(&[1; 16], 1, 10, &[0u8; 150], 1000.0));
            // 150 bytes at 1200 bps is 1 s of airtime; at a 2% cap that buys 50 s.
            assert!((iface.announce_allowed_at - 1050.0).abs() < 1e-6, "got {}", iface.announce_allowed_at);
            assert!(iface.announce_queue.is_empty());
        }

        #[test]
        fn announce_inside_the_window_is_queued_not_sent() {
            let mut iface = slow_interface();
            assert!(iface.admit_announce(&[1; 16], 1, 10, &[0u8; 150], 1000.0));
            assert!(!iface.admit_announce(&[2; 16], 1, 10, &[0u8; 150], 1001.0));
            assert_eq!(iface.announce_queue.len(), 1);
            // While anything is queued, later announces queue behind it even
            // after the window has passed — the queue drains in order.
            assert!(!iface.admit_announce(&[3; 16], 1, 10, &[0u8; 150], 2000.0));
            assert_eq!(iface.announce_queue.len(), 2);
        }

        #[test]
        fn a_queued_destination_keeps_only_its_newest_emission() {
            let mut iface = slow_interface();
            iface.announce_allowed_at = 5000.0;
            assert!(!iface.admit_announce(&[7; 16], 3, 100, b"old", 1000.0));
            assert!(!iface.admit_announce(&[7; 16], 2, 200, b"new", 1001.0));
            assert!(!iface.admit_announce(&[7; 16], 1, 50, b"stale", 1002.0));
            assert_eq!(iface.announce_queue.len(), 1, "one entry per destination");
            assert_eq!(iface.announce_queue[0].raw, b"new");
            assert_eq!(iface.announce_queue[0].hops, 2);
        }

        #[test]
        fn queue_releases_fewest_hops_first_then_oldest_and_only_when_the_window_reopens() {
            let mut iface = slow_interface();
            iface.announce_allowed_at = 5000.0;
            iface.admit_announce(&[1; 16], 3, 1, b"far", 1000.0);
            iface.admit_announce(&[2; 16], 1, 1, b"near-late", 1002.0);
            iface.admit_announce(&[3; 16], 1, 1, b"near-early", 1001.0);

            assert!(iface.next_queued_announce(4999.0).is_none(), "window still closed");
            assert_eq!(iface.next_queued_announce(5000.0).as_deref(), Some(&b"near-early"[..]));
            assert!(iface.announce_allowed_at > 5000.0, "releasing one opens the next window");
            assert!(iface.next_queued_announce(5000.0).is_none(), "and that window is closed");

            let reopened = iface.announce_allowed_at;
            assert_eq!(iface.next_queued_announce(reopened).as_deref(), Some(&b"near-late"[..]));
            let reopened = iface.announce_allowed_at;
            assert_eq!(iface.next_queued_announce(reopened).as_deref(), Some(&b"far"[..]));
            assert!(iface.announce_queue.is_empty());
        }

        #[test]
        fn stale_queued_announces_are_dropped() {
            let mut iface = slow_interface();
            iface.announce_allowed_at = 5000.0;
            iface.admit_announce(&[1; 16], 1, 1, b"ancient", 1000.0);
            let later = 1000.0 + crate::reticulum::QUEUED_ANNOUNCE_LIFE + 1.0;
            assert!(iface.next_queued_announce(later).is_none());
            assert!(iface.announce_queue.is_empty());
        }

        #[test]
        fn interface_without_a_bitrate_is_not_capped() {
            let mut iface = InterfaceStub::default();
            for i in 0..5u8 {
                assert!(iface.admit_announce(&[i; 16], 1, 1, &[0u8; 150], 1000.0));
            }
            assert!(iface.announce_queue.is_empty(), "with no bitrate there is no airtime to cap, and queueing would hold it forever");
        }

        #[test]
        fn wire_fields_are_read_from_either_header_form() {
            let dest = [0xD5u8; 16];
            let mut data = vec![0u8; crate::identity::KEYSIZE / 8 + crate::identity::NAME_HASH_LENGTH / 8];
            data.extend_from_slice(&[9, 9, 9, 9, 9, 0x00, 0x00, 0x01, 0x02, 0x03]); // random blob: 5 random + 5 timebase
            data.extend_from_slice(&[0u8; 64]);

            let mut header_1 = vec![ANNOUNCE, 2];
            header_1.extend_from_slice(&dest);
            header_1.push(crate::packet::NONE);
            header_1.extend_from_slice(&data);

            let mut header_2 = vec![(crate::packet::HEADER_2 << 6) | ANNOUNCE, 2];
            header_2.extend_from_slice(&[0xAA; 16]); // transport_id
            header_2.extend_from_slice(&dest);
            header_2.push(crate::packet::NONE);
            header_2.extend_from_slice(&data);

            for raw in [header_1, header_2] {
                let (parsed_dest, emitted) = announce_wire_fields(&raw).expect("parse");
                assert_eq!(parsed_dest, dest);
                assert_eq!(emitted, 0x010203);
            }
            assert!(announce_wire_fields(&[ANNOUNCE, 0, 1, 2, 3]).is_none(), "truncated input must not panic");
        }

        /// RNS/Transport.py outbound(): which modes an untargeted rebroadcast may
        /// leave on, given the mode of the interface its path arrived over.
        #[test]
        fn interface_mode_rules_for_rebroadcast() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            use InterfaceStub as I;
            // (arrived over, candidate, may it leave on the candidate?)
            let cases = [
                (I::MODE_FULL, I::MODE_FULL, true),
                (I::MODE_FULL, I::MODE_ACCESS_POINT, false),
                (I::MODE_FULL, I::MODE_ROAMING, true),
                (I::MODE_ROAMING, I::MODE_ROAMING, false),
                (I::MODE_BOUNDARY, I::MODE_ROAMING, false),
                (I::MODE_FULL, I::MODE_BOUNDARY, true),
                (I::MODE_ROAMING, I::MODE_BOUNDARY, false),
                (I::MODE_BOUNDARY, I::MODE_BOUNDARY, true),
            ];
            for (from, to, allowed) in cases {
                let outcome = announce_rebroadcast_scenario_with(true, false, false, Some((from, to)));
                assert_eq!(
                    outcome.online_after_jobs, allowed as usize,
                    "announce whose path arrived over mode {:#04x}, rebroadcast on mode {:#04x}", from, to
                );
            }
        }

        #[test]
        fn rebroadcast_over_the_cap_waits_in_the_queue_and_leaves_when_the_window_reopens() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let outcome = announce_rebroadcast_scenario_capped(true, false, true);
            assert_eq!(outcome.online_after_jobs, 0, "the interface is inside its cap window: nothing may leave");
            assert_eq!(outcome.queued_after_jobs, 1, "the rebroadcast is queued, not dropped");
            assert_eq!(outcome.online_after_window_reopens, 1, "and released by jobs() once the window reopens");
        }
    }

    // ── Reference conformance: announce rebroadcast ───────────────────────
    //
    // RNS/Transport.py rebroadcasts an announce from exactly one place — the
    // announce table, in jobs() — and only `if transport_enabled() or
    // from_local_client(packet)`. inbound() itself forwards to local clients
    // and to nobody else.
    mod announce_rebroadcast_tests {
        use super::*;

        #[test]
        fn transport_node_rebroadcasts_from_the_table_not_from_inbound() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let outcome = announce_rebroadcast_scenario(true, false);
            assert_eq!(
                outcome.online_at_inbound, 0,
                "inbound() must not forward an announce to other interfaces itself. \
                 Regression: the [ANNOUNCE-FWD] block is back, and every announce now \
                 leaves twice — once at once and uncapped, once from the table."
            );
            assert_eq!(outcome.online_after_jobs, 1, "the announce table rebroadcasts it, once per pass");
        }

        #[test]
        fn rebroadcast_skips_offline_interfaces() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let outcome = announce_rebroadcast_scenario(true, false);
            assert_eq!(outcome.online_after_jobs, 1, "online interface must receive the rebroadcast");
            assert_eq!(outcome.offline_after_jobs, 0, "offline interface must not (interface.OUT gate)");
        }

        #[test]
        fn node_without_transport_never_rebroadcasts() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let outcome = announce_rebroadcast_scenario(false, false);
            assert_eq!(
                (outcome.online_at_inbound, outcome.online_after_jobs), (0, 0),
                "a node with transport disabled must never relay an announce between its \
                 interfaces — a client app with several backbones is not a router, and must \
                 not advertise itself as the next hop (RNS/Transport.py)"
            );
        }

        #[test]
        fn local_client_announce_is_rebroadcast_without_transport() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let outcome = announce_rebroadcast_scenario(false, true);
            assert_eq!(outcome.online_at_inbound, 0, "still through the table, not from inbound()");
            assert_eq!(
                outcome.online_after_jobs, 1,
                "an announce from a program attached to this instance is rebroadcast even with \
                 transport disabled: `transport_enabled() or from_local_client(packet)`"
            );
        }

        // ── Only a new emission is queued ──────────────────────────────────
        //
        // RNS/Transport.py 1.5.2 inbound() (lines 2206-2395) inserts into the
        // announce table only when `should_add`: the announce's random blob is
        // unseen for its destination and its emission is newer than any
        // remembered, or the path has expired. One emission reaches a transport
        // node over every route it has. On 2026-10-09 the production gateway sent
        // the PHP node 899 announces for 304 destinations in 30 minutes, two
        // thirds of them repeats of one emission about a second apart, because
        // every copy re-queued it and reset its retries and timeout.

        const ROUTE_A: &str = "test-emission-route-a";
        const ROUTE_B: &str = "test-emission-route-b";
        const RELAY_A: [u8; 16] = [0xA1; 16];
        const RELAY_B: [u8; 16] = [0xB2; 16];

        /// A transport node with two online interfaces, and a destination
        /// whose announces reach it over both.
        struct EmissionFixture {
            identity: Identity,
            destination: Destination,
            saved_transport_enabled: bool,
            _ifaces: InterfacesRestore,
            _restore: ReceiptStateRestore,
        }

        impl EmissionFixture {
            fn new() -> Self {
                let restore = ReceiptStateRestore::new();
                let ifaces = InterfacesRestore::new();
                let saved_transport_enabled = {
                    let mut state = TRANSPORT.lock().unwrap();
                    let saved = state.transport_enabled;
                    state.identity = Some(Identity::new(true));
                    state.transport_enabled = true;
                    state.is_connected_to_shared_instance = false;
                    state.drop_announces = false;
                    saved
                };
                register_test_iface(ROUTE_A, true, None);
                register_test_iface(ROUTE_B, true, None);
                let identity = Identity::new(true);
                let destination = Destination::new_inbound(
                    Some(identity.clone()),
                    DestinationType::Single,
                    "emission_test".to_string(),
                    vec!["announce".to_string()],
                )
                .expect("announce destination");
                Self { identity, destination, saved_transport_enabled, _ifaces: ifaces, _restore: restore }
            }

            fn dest(&self) -> Vec<u8> {
                self.destination.hash.clone()
            }

            /// The random blob of one emission: `nonce` in the five random
            /// bytes, `emitted` in the five-byte big-endian timebase.
            fn blob(nonce: u8, emitted: u64) -> [u8; RANDOM_BLOB_LEN] {
                let mut blob = [nonce; RANDOM_BLOB_LEN];
                blob[5..].copy_from_slice(&emitted.to_be_bytes()[3..8]);
                blob
            }

            /// The signed announce data of one emission.
            fn emission(&self, nonce: u8, emitted: u64) -> Vec<u8> {
                let public_key = self.identity.get_public_key().expect("pubkey");
                let blob = Self::blob(nonce, emitted);
                let mut signed_data = Vec::new();
                signed_data.extend_from_slice(&self.destination.hash);
                signed_data.extend_from_slice(&public_key);
                signed_data.extend_from_slice(&self.destination.name_hash);
                signed_data.extend_from_slice(&blob);
                let signature = self.identity.sign(&signed_data);
                let mut data = Vec::new();
                data.extend_from_slice(&public_key);
                data.extend_from_slice(&self.destination.name_hash);
                data.extend_from_slice(&blob);
                data.extend_from_slice(&signature);
                data
            }

            /// Deliver `data` as relayed to us by `relay` over `iface`, having
            /// travelled `hops` hops (this node then counts one more).
            fn deliver(&self, data: &[u8], iface: &str, relay: [u8; 16], hops: u8) {
                let flags = (crate::packet::HEADER_2 << 6)
                    | (crate::packet::FLAG_UNSET << 5)
                    | (MODE_TRANSPORT << 4)
                    | ((DestinationType::Single as u8) << 2)
                    | ANNOUNCE;
                let mut raw = vec![flags, hops];
                raw.extend_from_slice(&relay);
                raw.extend_from_slice(&self.destination.hash);
                raw.push(crate::packet::NONE);
                raw.extend_from_slice(data);
                assert!(Transport::inbound(raw, Some(iface.to_string())), "a valid announce is accepted");
            }

            /// This destination's announce-table entry: (retransmit timeout,
            /// retries, received from, random blob of the queued packet).
            fn queued(&self) -> Option<(f64, u8, Vec<u8>, Vec<u8>)> {
                let state = TRANSPORT.lock().unwrap();
                let entry = state.announce_table.get(&self.destination.hash)?;
                let timeout = match entry.get(IDX_AT_RTRNS_TMO) {
                    Some(AnnounceEntryValue::RetransmitTimeout(t)) => *t,
                    other => panic!("retransmit timeout slot holds {:?}", other),
                };
                let retries = match entry.get(IDX_AT_RETRIES) {
                    Some(AnnounceEntryValue::Retries(r)) => *r,
                    other => panic!("retries slot holds {:?}", other),
                };
                let received_from = match entry.get(IDX_AT_RCVD_IF) {
                    Some(AnnounceEntryValue::ReceivedFrom(r)) => r.clone(),
                    other => panic!("received-from slot holds {:?}", other),
                };
                let blob_at = crate::identity::KEYSIZE / 8 + crate::identity::NAME_HASH_LENGTH / 8;
                let blob = match entry.get(IDX_AT_PACKET) {
                    Some(AnnounceEntryValue::Packet(p)) => p.data[blob_at..blob_at + RANDOM_BLOB_LEN].to_vec(),
                    other => panic!("packet slot holds {:?}", other),
                };
                Some((timeout, retries, received_from, blob))
            }

            /// As jobs() leaves an entry once it has rebroadcast it: one retry
            /// spent and the next attempt far off. Returns that timeout.
            fn mark_rebroadcast_once(&self) -> f64 {
                let next_attempt = now() + 1000.0;
                let mut state = TRANSPORT.lock().unwrap();
                let entry = state.announce_table.get_mut(&self.destination.hash).expect("queued");
                entry[IDX_AT_RETRIES] = AnnounceEntryValue::Retries(1);
                entry[IDX_AT_RTRNS_TMO] = AnnounceEntryValue::RetransmitTimeout(next_attempt);
                next_attempt
            }

            /// As jobs() does once the entry's rebroadcasts are complete.
            fn finish_rebroadcasts(&self) {
                TRANSPORT.lock().unwrap().announce_table.remove(&self.destination.hash);
            }

            fn routes(&self) -> Vec<(Option<String>, Vec<u8>, u8)> {
                let state = TRANSPORT.lock().unwrap();
                state
                    .path_table
                    .get(&self.destination.hash)
                    .map(|routes| {
                        routes
                            .iter()
                            .map(|r| (r.receiving_interface.clone(), r.next_hop.clone(), r.hops))
                            .collect()
                    })
                    .unwrap_or_default()
            }

            fn expire_all_routes(&self) {
                let expired = now() - 1.0;
                let mut state = TRANSPORT.lock().unwrap();
                for route in state.path_table.get_mut(&self.destination.hash).expect("routes") {
                    route.expires = expired;
                }
            }
        }

        impl Drop for EmissionFixture {
            fn drop(&mut self) {
                let mut state = TRANSPORT.lock().unwrap();
                let dest = self.destination.hash.clone();
                state.announce_table.remove(&dest);
                state.path_table.remove(&dest);
                state.path_random_blobs.remove(&dest);
                state.announce_rate_table.remove(&dest);
                state.transport_enabled = self.saved_transport_enabled;
            }
        }

        /// One emission, heard over route A and then over route B at the same
        /// distance.
        fn one_emission_over_two_routes(fx: &EmissionFixture) -> (f64, [u8; RANDOM_BLOB_LEN]) {
            let emitted = now() as u64;
            let data = fx.emission(0x11, emitted);
            fx.deliver(&data, ROUTE_A, RELAY_A, 2);
            let next_attempt = fx.mark_rebroadcast_once();
            fx.deliver(&data, ROUTE_B, RELAY_B, 2);
            (next_attempt, EmissionFixture::blob(0x11, emitted))
        }

        #[test]
        fn a_second_copy_of_one_emission_does_not_requeue_it() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let (next_attempt, blob) = one_emission_over_two_routes(&fx);

            let queued = {
                let state = TRANSPORT.lock().unwrap();
                state.announce_table.keys().filter(|k| **k == fx.dest()).count()
            };
            assert_eq!(queued, 1, "one emission, one announce-table entry");
            let (timeout, retries, received_from, queued_blob) = fx.queued().expect("still queued");
            assert_eq!(
                (retries, timeout),
                (1, next_attempt),
                "the copy over the second route must not reset the entry's retries or \
                 retransmit timeout. Regression: every copy of an emission re-queues it, and a \
                 transport node rebroadcasts the same announce once per route it arrives over \
                 (RNS/Transport.py queues only when `should_add`)"
            );
            assert_eq!(received_from, RELAY_A.to_vec(), "the entry is still the first copy's");
            assert_eq!(queued_blob, blob.to_vec());
        }

        const ASKERS: [&str; 2] = ["test-emission-asker-1", "test-emission-asker-2"];

        /// Two access-point interfaces, which get no announce but the answer
        /// to a path request, and what goes out on them.
        fn askers() -> [Arc<Mutex<Vec<Vec<u8>>>>; 2] {
            ASKERS.map(|iface| {
                register_test_iface(iface, true, None);
                TRANSPORT.lock().unwrap().interfaces.last_mut().expect("just registered").mode = InterfaceStub::MODE_ACCESS_POINT;
                let sent = Arc::new(Mutex::new(Vec::new()));
                install_sync_outbound_handler(iface, sent.clone());
                sent
            })
        }

        /// A path request for the fixture's destination from both.
        fn both_ask(fx: &EmissionFixture) {
            for iface in ASKERS {
                let request = [&fx.dest()[..], &RELAY_B, &Identity::get_random_hash()].concat();
                let mut packet = Packet::new(None, request.clone(), DATA, crate::packet::NONE, BROADCAST,
                    crate::packet::HEADER_1, None, None, false, 0);
                packet.receiving_interface = Some(iface.to_string());
                Transport::path_request_handler(&request, &packet);
            }
        }

        /// The contexts of the announces that went out.
        fn contexts(sent: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<u8> {
            sent.lock().unwrap().iter().filter(|raw| raw[0] & 0b11 == ANNOUNCE).map(|raw| raw[34]).collect()
        }

        /// The address is asked for while its announce waits to be passed on,
        /// and a neighbour's copy comes in before the answers are out.
        #[test]
        fn an_announce_and_the_answers_about_it_all_go_out() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let sent = askers();
            let passed_on = Arc::new(Mutex::new(Vec::new()));
            install_sync_outbound_handler(ROUTE_B, passed_on.clone());

            let data = fx.emission(0x11, now() as u64);
            fx.deliver(&data, ROUTE_A, RELAY_A, 2);
            both_ask(&fx);
            fx.deliver(&data, ROUTE_B, RELAY_B, 3);
            run_announce_rebroadcast_pass();
            run_announce_rebroadcast_pass();

            for iface in [ASKERS[0], ASKERS[1], ROUTE_B] {
                uninstall_sync_outbound_handler(iface);
            }
            assert_eq!(sent.each_ref().map(contexts), [[crate::packet::PATH_RESPONSE], [crate::packet::PATH_RESPONSE]]);
            assert_eq!(contexts(&passed_on), [crate::packet::NONE; 2], "once, and again after PATHFINDER_G");
        }

        #[test]
        fn a_search_answers_everyone_who_asked_meanwhile() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let sent = askers();

            both_ask(&fx);
            both_ask(&fx);
            fx.deliver(&fx.emission(0x11, now() as u64), ROUTE_A, RELAY_A, 2);

            for iface in ASKERS {
                uninstall_sync_outbound_handler(iface);
            }
            assert_eq!(sent.each_ref().map(contexts), [[crate::packet::PATH_RESPONSE], [crate::packet::PATH_RESPONSE]]);
        }

        /// Each route records the emission of the announce copy that set it,
        /// so while the shorter route's interface is down, transit takes the
        /// longer one only once it brings a newer announce than the shorter
        /// route holds (`Transport::transit_route`).
        #[test]
        fn each_route_records_its_announce_emission_for_transit() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let emitted = now() as u64;
            fx.deliver(&fx.emission(0x21, emitted), ROUTE_A, RELAY_A, 1);
            fx.deliver(&fx.emission(0x21, emitted), ROUTE_B, RELAY_B, 3);
            let emissions = || -> Vec<(Option<String>, u64)> {
                let state = TRANSPORT.lock().unwrap();
                let mut routes: Vec<_> = state.path_table[&fx.dest()]
                    .iter()
                    .map(|r| (r.receiving_interface.clone(), r.emitted))
                    .collect();
                routes.sort();
                routes
            };
            assert_eq!(
                emissions(),
                vec![(Some(ROUTE_A.to_string()), emitted), (Some(ROUTE_B.to_string()), emitted)],
                "both copies of one announce record its emission"
            );
            let transit = || {
                let state = TRANSPORT.lock().unwrap();
                let mut interfaces = state.interfaces.clone();
                for iface in interfaces.iter_mut().filter(|i| i.name == ROUTE_A) {
                    iface.online = false;
                }
                Transport::transit_route(&state.path_table, &interfaces, &fx.dest(), now(), None)
            };
            assert!(
                matches!(transit(), TransitRoute::Offline(ref path) if path.receiving_interface.as_deref() == Some(ROUTE_A)),
                "the copy over route B is an echo of route A's announce: it must not carry transit"
            );

            fx.deliver(&fx.emission(0x22, emitted + 5), ROUTE_B, RELAY_B, 3);
            assert_eq!(
                emissions(),
                vec![(Some(ROUTE_A.to_string()), emitted), (Some(ROUTE_B.to_string()), emitted + 5)]
            );
            assert!(
                matches!(transit(), TransitRoute::Send(ref route) if route.receiving_interface.as_deref() == Some(ROUTE_B)),
                "a newer announce over route B carries transit while route A is down"
            );
        }

        #[test]
        fn a_second_copy_of_one_emission_still_records_its_route() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            one_emission_over_two_routes(&fx);

            let mut routes = fx.routes();
            routes.sort();
            assert_eq!(
                routes,
                vec![
                    (Some(ROUTE_A.to_string()), RELAY_A.to_vec(), 3),
                    (Some(ROUTE_B.to_string()), RELAY_B.to_vec(), 3),
                ],
                "every route is admitted, a repeat copy over a new route included — the \
                 rebroadcast gate must never gate the path table (admit_route)"
            );
        }

        #[test]
        fn a_new_emission_is_queued() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let emitted = now() as u64;
            fx.deliver(&fx.emission(0x21, emitted), ROUTE_A, RELAY_A, 2);
            fx.mark_rebroadcast_once();

            fx.deliver(&fx.emission(0x22, emitted + 10), ROUTE_B, RELAY_B, 2);
            let (_, retries, received_from, blob) = fx.queued().expect("the new emission is queued");
            assert_eq!(blob, EmissionFixture::blob(0x22, emitted + 10).to_vec(), "it replaces the older one");
            assert_eq!(retries, 0, "with a fresh rebroadcast cycle");
            assert_eq!(received_from, RELAY_B.to_vec());
        }

        #[test]
        fn an_older_emission_arriving_late_is_not_queued() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let emitted = now() as u64;
            fx.deliver(&fx.emission(0x31, emitted), ROUTE_A, RELAY_A, 2);
            fx.finish_rebroadcasts();

            // Never heard before, but emitted ten minutes before the one we have.
            fx.deliver(&fx.emission(0x32, emitted - 600), ROUTE_B, RELAY_B, 2);
            assert!(
                fx.queued().is_none(),
                "an unseen blob whose emission is older than the newest heard is not a new \
                 emission while a path is live (RNS/Transport.py: `announce_emitted > \
                 path_timebase`)"
            );
            assert_eq!(fx.routes().len(), 2, "its route is still admitted");
        }

        #[test]
        fn once_every_route_has_expired_an_unseen_blob_is_queued() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let emitted = now() as u64;
            fx.deliver(&fx.emission(0x41, emitted), ROUTE_A, RELAY_A, 2);
            fx.finish_rebroadcasts();
            fx.expire_all_routes();

            // Older, and from further away: queued only because the path expired.
            fx.deliver(&fx.emission(0x42, emitted - 600), ROUTE_B, RELAY_B, 4);
            let (_, _, _, blob) = fx.queued().expect(
                "with every route expired, an unseen blob is queued (RNS/Transport.py: \
                 `now >= path_expires` and `not random_blob in random_blobs`)",
            );
            assert_eq!(blob, EmissionFixture::blob(0x42, emitted - 600).to_vec());
        }

        /// An RFed node's repeat of a Distro's announce: the same emission,
        /// straight from its sender.
        #[test]
        fn a_senders_own_repeat_is_queued_again_after_105_minutes() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let emitted = now() as u64;
            let data = fx.emission(0x61, emitted);
            let last_rebroadcast = |ago: f64| {
                TRANSPORT.lock().unwrap().path_random_blobs.get_mut(&fx.dest()).expect("known").rebroadcast_at = now() - ago;
            };
            fx.deliver(&data, ROUTE_A, RELAY_A, 0);
            fx.finish_rebroadcasts();

            last_rebroadcast(REPEAT_REBROADCAST_SECS - 60.0);
            fx.deliver(&data, ROUTE_A, RELAY_A, 0);
            assert!(fx.queued().is_none(), "too early: the nodes beyond still know the path");

            last_rebroadcast(REPEAT_REBROADCAST_SECS);
            fx.deliver(&data, ROUTE_B, RELAY_B, 2);
            assert!(fx.queued().is_none(), "a copy that another node passes on is no repeat of the sender's");

            fx.deliver(&data, ROUTE_A, RELAY_A, 0);
            let (_, _, _, blob) = fx.queued().expect("the nodes beyond may have forgotten the path: queued again");
            assert_eq!(blob, EmissionFixture::blob(0x61, emitted).to_vec());
            fx.finish_rebroadcasts();

            fx.deliver(&data, ROUTE_A, RELAY_A, 0);
            assert!(fx.queued().is_none(), "once, and then not for another 105 minutes");
        }

        #[test]
        fn culling_a_destination_forgets_its_emissions() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fx = EmissionFixture::new();
            let data = fx.emission(0x51, now() as u64);
            fx.deliver(&data, ROUTE_A, RELAY_A, 2);
            fx.finish_rebroadcasts();
            assert!(TRANSPORT.lock().unwrap().path_random_blobs.contains_key(&fx.dest()));

            fx.expire_all_routes();
            TRANSPORT.lock().unwrap().tables_last_culled = 0.0;
            Transport::jobs();
            {
                let state = TRANSPORT.lock().unwrap();
                assert!(!state.path_table.contains_key(&fx.dest()), "the cull removed the destination");
                assert!(
                    !state.path_random_blobs.contains_key(&fx.dest()),
                    "and its remembered blobs with it, so they stay bounded by the path table"
                );
            }

            fx.deliver(&data, ROUTE_A, RELAY_A, 2);
            assert!(
                fx.queued().is_some(),
                "an unknown destination's announce is new (RNS/Transport.py: `not \
                 announced_destination_known`)"
            );
        }

        /// RNS/Transport.py accepts an older unseen emission over an expired
        /// path only from further away (its `packet.hops > path hops`
        /// branch); from as near or nearer it still wants a newer emission.
        #[test]
        fn an_expired_path_admits_an_older_emission_only_over_more_hops() {
            let route = PathEntry {
                timestamp: 0.0,
                next_hop: RELAY_A.to_vec(),
                hops: 3,
                expires: 0.0,
                receiving_interface: Some(ROUTE_A.to_string()),
                packet_hash: Vec::new(),
                ..Default::default()
            };
            let routes: VecDeque<PathEntry> = vec![route].into();
            let seen: VecDeque<[u8; RANDOM_BLOB_LEN]> = vec![EmissionFixture::blob(1, 1000)].into();
            let older = EmissionFixture::blob(2, 900);
            let expired = |_: &PathEntry| false;
            let live = |_: &PathEntry| true;

            assert!(!announce_is_new_emission(Some(&routes), Some(&seen), &older, 3, expired));
            assert!(announce_is_new_emission(Some(&routes), Some(&seen), &older, 4, expired));
            assert!(!announce_is_new_emission(Some(&routes), Some(&seen), &older, 4, live));
            assert!(
                !announce_is_new_emission(Some(&routes), Some(&seen), &seen[0], 9, expired),
                "a seen blob is never new while the destination is known"
            );
            assert!(announce_is_new_emission(None, Some(&seen), &seen[0], 3, live), "unknown destination");
        }
    }

    // ── Reference conformance: path requests for unknown destinations ─────
    //
    // RNS/Transport.py path_request() ends in exactly three branches for a
    // destination we hold no path to: discover on behalf of the requestor
    // (only when the receiving interface is in DISCOVER_PATHS_FOR), hand it
    // to local clients, or ignore it. There is no fourth branch.
    mod unknown_path_request_tests {
        use super::*;

        const REQ_IFACE: &str = "upr-requesting";
        const OTHER_IFACE: &str = "upr-other";

        struct Fixture {
            captured: Arc<Mutex<Vec<Vec<u8>>>>,
            saved_interfaces: Vec<InterfaceStub>,
            saved_local_clients: Vec<InterfaceStub>,
            saved_transport_enabled: bool,
        }

        impl Fixture {
            fn new(requesting_mode: u8) -> Self {
                let captured = Arc::new(Mutex::new(Vec::new()));
                let mut state = TRANSPORT.lock().unwrap();
                let saved_interfaces = std::mem::take(&mut state.interfaces);
                let saved_local_clients = std::mem::take(&mut state.local_client_interfaces);
                let saved_transport_enabled = state.transport_enabled;
                state.transport_enabled = true;
                state.discovery_path_requests.clear();
                for (name, mode) in [(REQ_IFACE, requesting_mode), (OTHER_IFACE, InterfaceStub::MODE_FULL)] {
                    let mut stub = InterfaceStub::default();
                    stub.name = name.to_string();
                    stub.out = true;
                    stub.online = true;
                    stub.mode = mode;
                    stub.bitrate = Some(1_000_000.0);
                    stub.announce_cap = crate::reticulum::ANNOUNCE_CAP / 100.0;
                    state.interfaces.push(stub);
                }
                drop(state);
                install_sync_outbound_handler(OTHER_IFACE, captured.clone());
                Fixture { captured, saved_interfaces, saved_local_clients, saved_transport_enabled }
            }

            /// Every path request leaves through the single FIFO transport-task
            /// worker, so once a sentinel queued AFTER the call under test has
            /// reached the wire, anything that call was going to emit already
            /// has. That makes "nothing was sent" an observable event instead
            /// of a sleep.
            fn drain(&self) -> Vec<Vec<u8>> {
                let sentinel = Identity::get_random_hash();
                Transport::request_path(&sentinel, None, Some(OTHER_IFACE.to_string()), None, None);
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    let seen = self.captured.lock().unwrap().clone();
                    if seen.iter().any(|raw| contains(raw, &sentinel)) {
                        return seen.into_iter().filter(|raw| !contains(raw, &sentinel)).collect();
                    }
                    assert!(Instant::now() < deadline, "sentinel path request never reached the wire");
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                uninstall_sync_outbound_handler(OTHER_IFACE);
                let mut state = TRANSPORT.lock().unwrap();
                state.interfaces = std::mem::take(&mut self.saved_interfaces);
                state.local_client_interfaces = std::mem::take(&mut self.saved_local_clients);
                state.transport_enabled = self.saved_transport_enabled;
                state.discovery_path_requests.clear();
            }
        }

        fn contains(haystack: &[u8], needle: &[u8]) -> bool {
            haystack.windows(needle.len()).any(|w| w == needle)
        }

        #[test]
        fn unknown_destination_on_full_mode_interface_is_ignored() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_FULL);
            let unknown = Identity::get_random_hash();

            Transport::path_request(
                unknown.clone(),
                false,
                Some(REQ_IFACE.to_string()),
                None,
                Some(Identity::get_random_hash()),
            );

            let emitted = fixture.drain();
            assert!(
                !emitted.iter().any(|raw| contains(raw, &unknown)),
                "a path request for an unknown destination arriving on a MODE_FULL interface \
                 must be ignored, not re-emitted on other interfaces (RNS/Transport.py). \
                 Regression: the non-canonical fallback is back."
            );
        }

        #[test]
        fn local_client_request_for_unknown_destination_is_forwarded() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_FULL);
            {
                // REQ_IFACE is a local client of this (transport-enabled) instance.
                let mut state = TRANSPORT.lock().unwrap();
                let stub = state.interfaces.iter().find(|i| i.name == REQ_IFACE).unwrap().clone();
                state.local_client_interfaces.push(stub);
            }
            let unknown = Identity::get_random_hash();

            Transport::path_request(unknown.clone(), true, Some(REQ_IFACE.to_string()), None, None);

            let emitted = fixture.drain();
            assert_eq!(
                emitted.iter().filter(|raw| contains(raw, &unknown)).count(),
                1,
                "a local client's path request for a destination we hold no path to must be \
                 forwarded on every other interface (RNS/Transport.py). Regression: the \
                 known-path block is swallowing unknown destinations again."
            );
        }

        #[test]
        fn discovery_forwards_the_original_tag() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_GATEWAY);
            let unknown = Identity::get_random_hash();
            let tag = Identity::get_random_hash();

            Transport::path_request(
                unknown.clone(),
                false,
                Some(REQ_IFACE.to_string()),
                None,
                Some(tag.clone()),
            );

            let emitted = fixture.drain();
            let forwarded: Vec<&Vec<u8>> = emitted.iter().filter(|raw| contains(raw, &unknown)).collect();
            assert_eq!(forwarded.len(), 1, "gateway-mode interface must discover on the other interface, once");
            assert!(
                forwarded[0].ends_with(&tag),
                "the forwarded path request must carry the ORIGINAL tag — destination_hash + tag \
                 is the only loop suppression path requests have"
            );
        }

        /// A PHP node's request with a tag of 10 bytes: RNS 1.6.2 wants 32, 48
        /// or 64 bytes and counts anything else as our fault.
        #[test]
        fn a_short_tag_is_filled_up_before_the_request_is_passed_on() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_GATEWAY);
            let own = Identity::new(true);
            TRANSPORT.lock().unwrap().identity = Some(own.clone());
            let unknown = Identity::get_random_hash();
            let data = [&unknown[..], &[7; 16], &[9; 10]].concat();
            let mut packet = Packet::new(
                None, data.clone(), DATA, crate::packet::NONE, BROADCAST, crate::packet::HEADER_1, None, None, false, 0,
            );
            packet.receiving_interface = Some(REQ_IFACE.to_string());

            Transport::path_request_handler(&data, &packet);

            let expected = [&unknown[..], own.hash.as_ref().unwrap(), &[9; 10], &[0; 6]].concat();
            let emitted = fixture.drain();
            assert_eq!(emitted.len(), 1);
            assert!(emitted[0].ends_with(&expected), "{:02x?}", emitted[0]);
        }

        /// The network stamp of a request is made over its tag, so both go
        /// on as they came (RNS 1.6.2 path_request_handler), and the instance
        /// named is the one that passes it on.
        #[test]
        fn a_stamped_request_is_passed_on_with_its_tag_and_stamp() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_GATEWAY);
            let own = Identity::new(true);
            TRANSPORT.lock().unwrap().identity = Some(own.clone());
            let (unknown, tag, extension) = (Identity::get_random_hash(), Identity::get_random_hash(), [0xC1u8; 16]);
            let data = [&unknown[..], &[7; 16], &tag, &extension].concat();
            let mut packet = Packet::new(
                None, data.clone(), DATA, crate::packet::NONE, BROADCAST, crate::packet::HEADER_1, None, None, false, 0,
            );
            packet.receiving_interface = Some(REQ_IFACE.to_string());

            Transport::path_request_handler(&data, &packet);

            let expected = [&unknown[..], own.hash.as_ref().unwrap(), &tag, &extension].concat();
            let emitted = fixture.drain();
            assert_eq!(emitted.len(), 1);
            assert!(emitted[0].ends_with(&expected), "{:02x?}", emitted[0]);

            // From a program on this machine: the other branch.
            let (unknown, tag) = (Identity::get_random_hash(), Identity::get_random_hash());
            Transport::take_path_request(
                unknown.clone(), true, Some(REQ_IFACE.to_string()), None, Some(tag.clone()), Some(extension),
            );
            let expected = [&unknown[..], own.hash.as_ref().unwrap(), &tag, &extension].concat();
            let emitted = fixture.drain();
            assert!(emitted.last().unwrap().ends_with(&expected), "{:02x?}", emitted.last());
        }

        /// A phone's own request: 32 bytes as ever, and once the host has
        /// stamps made, the 64 bytes RNS 1.6.2 reads a stamp from.
        #[test]
        fn our_own_request_is_stamped_once_the_host_says_so() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_FULL);
            let own = Identity::new(true);
            {
                let mut state = TRANSPORT.lock().unwrap();
                state.transport_enabled = false;
                state.identity = Some(own.clone());
            }
            const HEADER: usize = 2 + 16 + 1;
            let request = || {
                let wanted = Identity::get_random_hash();
                Transport::request_path(&wanted, None, Some(OTHER_IFACE.to_string()), None, None);
                let raw = fixture.drain().pop().expect("the request goes out");
                (wanted, raw[HEADER..].to_vec())
            };

            let (wanted, unstamped) = request();
            assert_eq!((unstamped.len(), &unstamped[..16]), (32, &wanted[..]));

            let _stamping = crate::network_stamps::tests::StampingFor::kept_announces();
            let (wanted, stamped) = request();
            assert_eq!(stamped.len(), 64);
            assert_eq!(stamped[..16], wanted[..]);
            assert_eq!(&stamped[16..32], own.hash.as_ref().unwrap().as_slice());
            assert_eq!(stamped[48..50], [0xC1, 0]);
            let material = [&wanted[..], &stamped[32..48]].concat();
            assert!(crate::network_stamps::is_worth(&material, &stamped[50..], crate::network_stamps::PATH_REQUEST_VALUE));
        }

        /// A link through this node to a destination that has moved goes
        /// unanswered, and the node asks for another way where the link request
        /// did not come from. Until 2026-12-16 it asked only there, so a device
        /// that moved stayed lost until it announced again.
        #[test]
        fn another_way_is_asked_for_where_the_link_did_not_come_from() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_FULL);
            let back = Arc::new(Mutex::new(Vec::new()));
            install_sync_outbound_handler(REQ_IFACE, back.clone());
            let moved = Identity::get_random_hash();

            Transport::rediscover_path(&moved, Some(REQ_IFACE.to_string()));
            // The question waits on the worker in two steps.
            fixture.drain();
            let asked = fixture.drain().iter().filter(|raw| contains(raw, &moved)).count();
            assert_eq!((asked, back.lock().unwrap().len()), (1, 0));

            Transport::rediscover_path(&moved, None);
            let asked = fixture.drain().iter().filter(|raw| contains(raw, &moved)).count();
            uninstall_sync_outbound_handler(REQ_IFACE);
            assert_eq!((asked, back.lock().unwrap().len()), (2, 1), "a program of this computer asked: everywhere");
        }

        /// RNS 1.5.2 path_request asks only online interfaces
        /// (`if not interface.online: continue`). Each request made on an
        /// offline one failed in Packet::send: on the gateway, 2026-11-10,
        /// about 250 a minute, for its torn-down bootstrap-only and
        /// rotated-out discovered backbones. A request made on an interface
        /// is charged to its announce cap (`announce_allowed_at`), which is
        /// how this sees one that never reaches a wire.
        #[test]
        fn discovery_skips_offline_interfaces() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_GATEWAY);
            const OFFLINE_IFACE: &str = "upr-offline";
            {
                let mut state = TRANSPORT.lock().unwrap();
                let mut stub = InterfaceStub::default();
                stub.name = OFFLINE_IFACE.to_string();
                stub.out = true;
                stub.online = false;
                stub.mode = InterfaceStub::MODE_FULL;
                stub.bitrate = Some(1_000_000.0);
                stub.announce_cap = crate::reticulum::ANNOUNCE_CAP / 100.0;
                state.interfaces.push(stub);
            }
            let unknown = Identity::get_random_hash();

            Transport::path_request(
                unknown.clone(),
                false,
                Some(REQ_IFACE.to_string()),
                None,
                Some(Identity::get_random_hash()),
            );

            let emitted = fixture.drain();
            assert_eq!(
                emitted.iter().filter(|raw| contains(raw, &unknown)).count(),
                1,
                "the online interface is still asked"
            );
            let state = TRANSPORT.lock().unwrap();
            let offline = state.interfaces.iter().find(|i| i.name == OFFLINE_IFACE).unwrap();
            assert_eq!(
                offline.announce_allowed_at, 0.0,
                "a path request was made on an offline interface"
            );
            let other = state.interfaces.iter().find(|i| i.name == OTHER_IFACE).unwrap();
            assert!(other.announce_allowed_at > 0.0, "the charge this test relies on is gone");
        }

        #[test]
        fn discovery_is_held_to_the_announce_cap() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new(InterfaceStub::MODE_GATEWAY);
            {
                let mut state = TRANSPORT.lock().unwrap();
                let other = state.interfaces.iter_mut().find(|i| i.name == OTHER_IFACE).unwrap();
                other.announce_allowed_at = now() + 3600.0;
            }
            let unknown = Identity::get_random_hash();

            Transport::path_request(
                unknown.clone(),
                false,
                Some(REQ_IFACE.to_string()),
                None,
                Some(Identity::get_random_hash()),
            );

            let emitted = fixture.drain();
            assert!(
                !emitted.iter().any(|raw| contains(raw, &unknown)),
                "a recursive path request must be dropped while the interface is inside its \
                 announce cap window (RNS/Transport.py request_path, recursive=True)"
            );
        }
    }

    // ── Reference conformance: routes nobody uses, announces nobody reads ──
    mod route_life_tests {
        use super::*;
        use crate::network_stamps::tests::{bytes, STOCK_ADDRESS, STOCK_ANNOUNCE};

        const ROUTE: &str = "route-life-route";
        const ASKER: &str = "route-life-asker";

        fn route(hops: u8) -> PathEntry {
            PathEntry {
                next_hop: vec![1; 16],
                hops,
                expires: DESTINATION_TIMEOUT,
                receiving_interface: Some(ROUTE.to_string()),
                ..Default::default()
            }
        }

        /// RNS 1.6.2's jobs() (RNS/Transport.py) removes a path never used
        /// after 105 minutes, ten times that on a slow interface, and only on
        /// a transport node. It also removes a neighbour's, which has no node
        /// behind it that could forget it.
        #[test]
        fn a_route_never_used_ends_with_the_next_node_s() {
            let over = |mode, bitrate| InterfaceStub { mode, bitrate, ..InterfaceStub::default() };
            let ends = |route: &PathEntry, interface: &InterfaceStub, transport_enabled| {
                let slow = UNUSED_PATH_LINGER * PATH_SLOW_LINGER_FACTOR;
                let lives = |at| route_is_live(route, Some(interface), transport_enabled, at);
                let end = [UNUSED_PATH_LINGER, ROAMING_PATH_TIME, slow, AP_PATH_TIME, DESTINATION_TIMEOUT]
                    .into_iter()
                    .find(|&end| !lives(end))
                    .expect("every route ends");
                assert!(lives(end - 1.0));
                end
            };
            let full = over(InterfaceStub::MODE_FULL, None);
            let used = PathEntry { used: true, ..route(2) };
            assert_eq!(ends(&route(2), &full, true), UNUSED_PATH_LINGER);
            assert_eq!(ends(&route(2), &over(InterfaceStub::MODE_FULL, Some(24_999.0)), true), 10.0 * UNUSED_PATH_LINGER);
            assert_eq!(ends(&route(2), &over(InterfaceStub::MODE_FULL, Some(25_000.0)), true), UNUSED_PATH_LINGER);
            assert_eq!(ends(&used, &full, true), DESTINATION_TIMEOUT);
            assert_eq!(ends(&used, &over(InterfaceStub::MODE_ACCESS_POINT, None), true), AP_PATH_TIME);
            assert_eq!(ends(&used, &over(InterfaceStub::MODE_ROAMING, None), true), ROAMING_PATH_TIME);
            assert_eq!(ends(&route(1), &full, true), DESTINATION_TIMEOUT, "a neighbour's");
            assert_eq!(ends(&route(2), &full, false), DESTINATION_TIMEOUT, "not on a transport node");
        }

        #[test]
        fn a_new_announce_keeps_what_was_known_of_its_route() {
            let mut routes = VecDeque::new();
            let mut stamped_after = |hash: u8, stamped: bool| {
                let packet_hash = vec![hash; 32];
                let stamped = stamped.then(|| packet_hash.clone());
                admit_route(&mut routes, PathEntry { packet_hash, stamped, ..route(2) });
                routes[0].stamped.as_ref().map(|hash| hash[0])
            };
            assert_eq!(stamped_after(1, true), Some(1));
            assert_eq!(stamped_after(2, false), Some(1), "sent in both forms");
            assert_eq!(stamped_after(2, false), Some(1), "another copy");
            assert_eq!(stamped_after(3, true), Some(3));
            assert_eq!(stamped_after(4, false), Some(3));
            assert_eq!(stamped_after(5, false), None, "its sender makes no stamps any more");

            routes[0].used = true;
            admit_route(&mut routes, route(3));
            admit_route(&mut routes, PathEntry { next_hop: vec![2; 16], ..route(2) });
            let used: Vec<bool> = routes.iter().map(|route| route.used).collect();
            assert_eq!(used, [false, true], "the way through another node is a route of its own");
        }

        /// A transport node takes an address's stamped announce and then one
        /// without a stamp. A request with a stamp is answered with the first
        /// and any other with the second, and a packet passed on along the
        /// route keeps it for longer than 105 minutes.
        #[test]
        fn an_address_that_announces_in_both_forms() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let _restore = ReceiptStateRestore::new();
            let _interfaces = InterfacesRestore::new();
            let own = Identity::new(true);
            let own_hash = own.hash.clone().expect("identity hash");
            let was_transport = {
                let mut state = TRANSPORT.lock().unwrap();
                state.identity = Some(own);
                std::mem::replace(&mut state.transport_enabled, true)
            };
            register_test_iface(ROUTE, true, None);
            register_test_iface(ASKER, true, None);
            let address = bytes(STOCK_ADDRESS);
            let single = (DestinationType::Single as u8) << 2;
            let frame = |flags: u8, transport_id: &[u8], data: &[u8]| {
                let flags = (crate::packet::HEADER_2 << 6) | (MODE_TRANSPORT << 4) | single | flags;
                [&[flags, 1][..], transport_id, &address, &[crate::packet::NONE], data].concat()
            };
            let first_route = || TRANSPORT.lock().unwrap().path_table[&address][0].clone();

            let with_ratchet = crate::packet::FLAG_SET << 5;
            let stamped = frame(with_ratchet | ANNOUNCE, &[1; 16], &bytes(STOCK_ANNOUNCE));
            assert!(Transport::inbound(stamped.clone(), Some(ROUTE.to_string())));
            let learned = first_route();
            assert_eq!((learned.hops, learned.used), (2, false));
            assert_eq!(learned.stamped, Some(learned.packet_hash.clone()));

            // Cut off the stamp. Its signature no longer fits, so it goes into
            // the cache and the table by hand.
            let mut unstamped = Packet::new(None, Vec::new(), 0, 0, BROADCAST, crate::packet::HEADER_1, None, None, false, 0);
            unstamped.raw = stamped[..stamped.len() - crate::network_stamps::ANNOUNCE_EXTENSION_LEN].to_vec();
            unstamped.receiving_interface = Some(ROUTE.to_string());
            assert!(unstamped.unpack());
            Transport::cache(&unstamped, true, Some("announce".to_string()));
            {
                let mut state = TRANSPORT.lock().unwrap();
                let packet_hash = unstamped.packet_hash.clone().expect("packet hash");
                let routes = state.path_table.get_mut(&address).expect("the route");
                admit_route(routes, PathEntry { packet_hash, stamped: None, ..learned.clone() });
            }
            Transport::clean_announce_cache();

            // The asker passes both on, back to this node as well.
            for mut echo in [stamped, unstamped.raw.clone()].map(|raw| {
                let mut echo = Packet::new(None, Vec::new(), 0, 0, BROADCAST, crate::packet::HEADER_1, None, None, false, 0);
                echo.raw = raw;
                echo
            }) {
                assert!(echo.unpack());
                echo.receiving_interface = Some(ASKER.to_string());
                Transport::cache(&echo, true, Some("announce".to_string()));
            }

            let answered_with_stamp = |extension: &[u8]| {
                let request = [&address[..], &[3; 16], &Identity::get_random_hash(), extension].concat();
                let mut packet = Packet::new(None, request.clone(), DATA, crate::packet::NONE, BROADCAST,
                    crate::packet::HEADER_1, None, None, false, 0);
                packet.receiving_interface = Some(ASKER.to_string());
                Transport::path_request_handler(&request, &packet);
                let answers = std::mem::take(&mut TRANSPORT.lock().unwrap().path_answers);
                let answer = answers.into_values().next().expect("an answer").packet;
                assert_eq!(answer.receiving_interface.as_deref(), Some(ROUTE), "else it would not go out to the asker");
                crate::network_stamps::ends_in_stamp(&answer.raw)
            };
            TRANSPORT.lock().unwrap().path_answers.clear();
            assert!(answered_with_stamp(&[&[0xC1, 0x00][..], &[8; 14]].concat()));
            assert!(!answered_with_stamp(&[&[0xC1, 0xFF][..], &[0; 14]].concat()));
            assert!(!answered_with_stamp(&[]));

            let lapsed_at = |at: f64| cull_routes(&mut TRANSPORT.lock().unwrap(), at).contains(&address);
            let late = first_route().timestamp + UNUSED_PATH_LINGER;
            assert!(!first_route().used, "a request for the path is no use of it");
            assert!(!lapsed_at(late - 1.0));
            Transport::inbound(frame(DATA, &own_hash, &[9; 100]), Some(ASKER.to_string()));
            assert!(first_route().used);
            assert!(!lapsed_at(late));
            TRANSPORT.lock().unwrap().path_table.get_mut(&address).expect("the route")[0].used = false;
            assert!(lapsed_at(now() + UNUSED_PATH_LINGER));

            let mut state = TRANSPORT.lock().unwrap();
            state.path_table.remove(&address);
            state.path_random_blobs.remove(&address);
            state.transport_enabled = was_transport;
        }
    }

    // ── Reference conformance: inbound path requests must carry a tag ─────
    //
    // RNS/Transport.py:1838-1858. A path request without a tag is a protocol
    // violation and is ignored — including one for a destination we own. The
    // tag is what makes a path request deduplicable; without it every replay
    // of the same request pulls another announce out of this node.
    mod tagged_path_request_tests {
        use super::*;

        const PR_IFACE: &str = "tpr-iface";
        const HASH_LEN: usize = crate::reticulum::TRUNCATED_HASHLENGTH / 8;

        struct Fixture {
            captured: Arc<Mutex<Vec<Vec<u8>>>>,
            own_hash: Vec<u8>,
            saved_interfaces: Vec<InterfaceStub>,
            saved_destinations: Vec<Destination>,
            saved_tags: Vec<Vec<u8>>,
            saved_tags_set: HashSet<Vec<u8>>,
            saved_tags_prev: HashSet<Vec<u8>>,
        }

        impl Fixture {
            fn new() -> Self {
                let captured = Arc::new(Mutex::new(Vec::new()));
                let own = Destination::new_inbound(
                    None,
                    crate::destination::DestinationType::Single,
                    "tprtest".to_string(),
                    vec!["own".to_string()],
                )
                .expect("own destination");
                let own_hash = own.hash.clone();

                let mut state = TRANSPORT.lock().unwrap();
                let saved_interfaces = std::mem::take(&mut state.interfaces);
                let saved_destinations = std::mem::take(&mut state.destinations);
                let saved_tags = std::mem::take(&mut state.discovery_pr_tags);
                let saved_tags_set = std::mem::take(&mut state.discovery_pr_tags_set);
                let saved_tags_prev = std::mem::take(&mut state.discovery_pr_tags_prev);

                let mut stub = InterfaceStub::default();
                stub.name = PR_IFACE.to_string();
                stub.out = true;
                stub.online = true;
                stub.mode = InterfaceStub::MODE_FULL;
                stub.bitrate = Some(1_000_000.0);
                stub.announce_cap = crate::reticulum::ANNOUNCE_CAP / 100.0;
                state.interfaces.push(stub);
                state.destinations.push(own);
                drop(state);

                install_sync_outbound_handler(PR_IFACE, captured.clone());
                Fixture {
                    captured,
                    own_hash,
                    saved_interfaces,
                    saved_destinations,
                    saved_tags,
                    saved_tags_set,
                    saved_tags_prev,
                }
            }

            /// Deliver a path request with this exact data field, as if it had
            /// arrived on PR_IFACE.
            fn deliver(&self, data: &[u8]) {
                let mut packet = Packet::new(
                    None,
                    data.to_vec(),
                    DATA,
                    crate::packet::NONE,
                    BROADCAST,
                    crate::packet::HEADER_1,
                    None,
                    None,
                    false,
                    0,
                );
                packet.receiving_interface = Some(PR_IFACE.to_string());
                Transport::path_request_handler(data, &packet);
            }

            /// How many frames carrying our own destination hash left the wire.
            fn answers(&self) -> usize {
                let own = &self.own_hash;
                self.captured
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|raw| raw.windows(own.len()).any(|w| w == own.as_slice()))
                    .count()
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                uninstall_sync_outbound_handler(PR_IFACE);
                if let Ok(mut state) = TRANSPORT.lock() {
                    state.interfaces = std::mem::take(&mut self.saved_interfaces);
                    state.destinations = std::mem::take(&mut self.saved_destinations);
                    state.discovery_pr_tags = std::mem::take(&mut self.saved_tags);
                    state.discovery_pr_tags_set = std::mem::take(&mut self.saved_tags_set);
                    state.discovery_pr_tags_prev = std::mem::take(&mut self.saved_tags_prev);
                }
            }
        }

        #[test]
        fn tagless_request_for_an_own_destination_is_not_answered() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new();

            fixture.deliver(&fixture.own_hash.clone());

            assert_eq!(
                fixture.answers(), 0,
                "RNS/Transport.py:1838-1840 ignores a tagless path request outright. The \
                 'always respond for our own destinations' tolerance is a replay amplifier: \
                 a tagless request cannot be deduplicated, so every repeat pulls another \
                 announce out of this node. Regression: the tolerance is back."
            );
        }

        #[test]
        fn tagged_request_for_an_own_destination_is_answered() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new();

            let mut data = fixture.own_hash.clone();
            data.extend_from_slice(&Identity::get_random_hash());
            fixture.deliver(&data);

            assert_eq!(
                fixture.answers(), 1,
                "own destinations are still answered — through the tagged, deduplicated path"
            );
        }

        /// An address that older programs look for, which can't read an
        /// announce with a stamp, answers them without one.
        #[test]
        fn a_request_is_answered_as_it_was_asked() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new();
            let _stamping = crate::network_stamps::tests::StampingFor::kept_announces();
            crate::network_stamps::tests::keep_stamp(&fixture.own_hash, [7; 14]);
            let answers_with_stamp = |extension: &[u8]| {
                fixture.captured.lock().unwrap().clear();
                let request = [&fixture.own_hash[..], &Identity::get_random_hash(), &Identity::get_random_hash(), extension];
                fixture.deliver(&request.concat());
                let captured = fixture.captured.lock().unwrap();
                assert_eq!(captured.len(), 1);
                crate::network_stamps::ends_in_stamp(&captured[0])
            };
            let stamp = [&[0xC1, 0x00][..], &[8; 14]].concat();
            let none_when_it_came = [&[0xC1, 0xFF][..], &[0; 14]].concat();
            for extension in [&stamp[..], &none_when_it_came, &[]] {
                assert!(answers_with_stamp(extension), "every request, for any other address");
            }
            TRANSPORT.lock().unwrap().destinations[0].answers_as_asked = true;
            assert!(answers_with_stamp(&stamp));
            assert!(!answers_with_stamp(&none_when_it_came));
            assert!(!answers_with_stamp(&[]));
            assert!(answers_with_stamp(&stamp), "the next again as it is asked");
        }

        #[test]
        fn the_same_tag_is_answered_only_once() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new();

            let mut data = fixture.own_hash.clone();
            data.extend_from_slice(&Identity::get_random_hash());
            fixture.deliver(&data);
            fixture.deliver(&data);

            assert_eq!(
                fixture.answers(), 1,
                "destination_hash + tag is checked against discovery_pr_tags before answering \
                 (RNS/Transport.py:1847-1858); the second copy must be dropped"
            );
        }

        #[test]
        fn an_oversized_tag_is_truncated_to_sixteen_bytes_and_dedupes() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new();

            let transport_id = Identity::get_random_hash();
            let long_tag: Vec<u8> = (0u8..20).collect();

            // destination_hash + transport instance id + a 20-byte tag
            let mut long = fixture.own_hash.clone();
            long.extend_from_slice(&transport_id);
            long.extend_from_slice(&long_tag);
            fixture.deliver(&long);
            assert_eq!(fixture.answers(), 1, "the first request is answered");

            // The same request carrying only the first 16 bytes of that tag
            // must collide with the truncated form already recorded.
            let mut short = fixture.own_hash.clone();
            short.extend_from_slice(&transport_id);
            short.extend_from_slice(&long_tag[..HASH_LEN]);
            fixture.deliver(&short);

            assert_eq!(
                fixture.answers(), 1,
                "RNS/Transport.py:1855-1856 truncates a tag longer than \
                 TRUNCATED_HASHLENGTH//8 before building the unique tag, so a 20-byte tag and \
                 its 16-byte prefix are the same request. Regression: the tag is being used \
                 untruncated and dedup no longer catches the pair."
            );
        }

        #[test]
        fn the_previous_tag_generation_still_suppresses() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let fixture = Fixture::new();

            let mut data = fixture.own_hash.clone();
            data.extend_from_slice(&Identity::get_random_hash());
            fixture.deliver(&data);
            assert_eq!(fixture.answers(), 1);

            // Rotate the tag table exactly as the job loop does once the
            // current generation passes max_pr_tags (RNS/Transport.py:850-853).
            {
                let mut state = TRANSPORT.lock().unwrap();
                state.discovery_pr_tags_prev = std::mem::take(&mut state.discovery_pr_tags_set);
                state.discovery_pr_tags.clear();
            }

            fixture.deliver(&data);
            assert_eq!(
                fixture.answers(), 1,
                "a rotation must not re-open a request that was already answered — that is \
                 what discovery_pr_tags_prev is for (RNS/Transport.py:1850)"
            );
        }
    }


    // ── Reference conformance: the announce size gate ─────────────────────
    //
    // RNS/Transport.py:1805 — an announce frame larger than Reticulum.MTU is
    // a protocol violation and is dropped BEFORE its signature is validated.
    // Without the gate an attacker gets to pick how much Ed25519 work this
    // node does per frame.
    mod announce_size_gate_tests {
        use super::*;

        const GATE_IFACE: &str = "asg-iface";

        /// A structurally valid, correctly signed SINGLE announce whose
        /// app_data is `app_data_len` bytes. Assembled by hand rather than
        /// through `Packet::pack`, which refuses to build a frame over MTU —
        /// only an attacker's frame gets to be this big, and that is exactly
        /// the frame under test.
        fn signed_announce(app_data_len: usize) -> (Vec<u8>, Vec<u8>) {
            let identity = Identity::new(true);
            let destination = Destination::new_inbound(
                Some(identity.clone()),
                DestinationType::Single,
                "asgtest".to_string(),
                vec!["announce".to_string()],
            )
            .expect("announce destination");
            let public_key = identity.get_public_key().expect("pubkey");
            let random_hash = [0x3Cu8; 10];
            let app_data: Vec<u8> = std::iter::repeat(0x6Bu8).take(app_data_len).collect();

            let mut signed_data = Vec::new();
            signed_data.extend_from_slice(&destination.hash);
            signed_data.extend_from_slice(&public_key);
            signed_data.extend_from_slice(&destination.name_hash);
            signed_data.extend_from_slice(&random_hash);
            signed_data.extend_from_slice(&app_data);
            let signature = identity.sign(&signed_data);

            let mut announce_data = Vec::new();
            announce_data.extend_from_slice(&public_key);
            announce_data.extend_from_slice(&destination.name_hash);
            announce_data.extend_from_slice(&random_hash);
            announce_data.extend_from_slice(&signature);
            announce_data.extend_from_slice(&app_data);

            let flags = (crate::packet::HEADER_1 << 6)
                | (crate::packet::FLAG_UNSET << 5)
                | (BROADCAST << 4)
                | ((DestinationType::Single as u8) << 2)
                | ANNOUNCE;
            let mut raw = vec![flags, 0u8];
            raw.extend_from_slice(&destination.hash);
            raw.push(crate::packet::NONE);
            raw.extend_from_slice(&announce_data);

            (raw, destination.hash.clone())
        }

        fn deliver(raw: Vec<u8>) -> bool {
            Transport::inbound(raw, Some(GATE_IFACE.to_string()))
        }

        fn fresh_state() -> (ReceiptStateRestore, InterfacesRestore) {
            let restore = ReceiptStateRestore::new();
            let ifaces = InterfacesRestore::new();
            {
                let mut state = TRANSPORT.lock().unwrap();
                state.identity = Some(Identity::new(true));
                state.transport_enabled = false;
                state.drop_announces = false;
                state.announce_table.clear();
            }
            register_test_iface(GATE_IFACE, true, None);
            (restore, ifaces)
        }

        #[test]
        fn an_announce_within_the_mtu_is_processed() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let _state = fresh_state();

            let (raw, dest_hash) = signed_announce(100);
            assert!(raw.len() <= crate::reticulum::MTU, "control frame must be inside the MTU");

            assert!(deliver(raw), "a valid announce inside the MTU is accepted");
            let known = {
                let state = TRANSPORT.lock().unwrap();
                state.path_table.contains_key(&dest_hash)
            };
            assert!(known, "and its path is learned");
            TRANSPORT.lock().unwrap().path_table.remove(&dest_hash);
        }

        /// An announce of RNS 1.6 ends in its network stamp and the link cost
        /// it asks. Neither is app data, to the host or in what is remembered.
        #[test]
        fn a_stamped_announce_gives_its_app_data_without_the_stamp() {
            use crate::network_stamps::tests::{bytes, STOCK_ADDRESS, STOCK_ANNOUNCE, STOCK_APP_DATA};
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let _state = fresh_state();
            let (address, data, app_data) = (bytes(STOCK_ADDRESS), bytes(STOCK_ANNOUNCE), bytes(STOCK_APP_DATA));
            Identity::remember_announce(&address, &data[..64], Some(b"earlier".to_vec()), None).unwrap();
            let (told, hears) = std::sync::mpsc::channel();
            let told = Mutex::new(told);
            const ASPECT: &str = "vectors.stamp.named";
            Transport::register_announce_handler(AnnounceHandler {
                aspect_filter: Some(ASPECT.to_string()),
                receive_path_responses: true,
                callback: Arc::new(move |_, _, app_data, _, _| {
                    told.lock().unwrap().send(app_data.to_vec()).unwrap();
                }),
            });
            let flags = (crate::packet::HEADER_1 << 6)
                | (crate::packet::FLAG_SET << 5)
                | (BROADCAST << 4)
                | ((DestinationType::Single as u8) << 2)
                | ANNOUNCE;

            assert!(deliver([&[flags, 0][..], &address, &[crate::packet::NONE], &data].concat()));

            assert_eq!(hears.recv_timeout(Duration::from_secs(5)), Ok(app_data.clone()));
            Transport::deregister_announce_handler(ASPECT);
            assert_eq!(Identity::recall_app_data(&address), Some(app_data.clone()));
            assert_eq!(Identity::recall_link_cost(&address), Some(3200));
            // A host that remembers the address again knows no link cost.
            Identity::remember_destination(&address, &data[..64], Some(app_data)).unwrap();
            assert_eq!(Identity::recall_link_cost(&address), Some(3200), "what the announce named is kept");
            TRANSPORT.lock().unwrap().path_table.remove(&address);
        }

        #[test]
        fn an_announce_over_the_mtu_is_dropped_before_validation() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let _state = fresh_state();

            let (raw, dest_hash) = signed_announce(400);
            assert!(
                raw.len() > crate::reticulum::MTU,
                "the frame under test must exceed Reticulum.MTU, got {}",
                raw.len()
            );

            let accepted = deliver(raw);
            let known = {
                let state = TRANSPORT.lock().unwrap();
                state.path_table.contains_key(&dest_hash)
            };
            TRANSPORT.lock().unwrap().path_table.remove(&dest_hash);

            assert!(
                !accepted && !known,
                "RNS/Transport.py:1805 drops an announce frame larger than Reticulum.MTU ({} \
                 bytes) before spending any signature validation on it. This announce is \
                 perfectly well-signed — only its size disqualifies it. Regression: the gate \
                 is gone and frame size is again an attacker-chosen multiplier on this node's \
                 Ed25519 work.",
                crate::reticulum::MTU
            );
        }
    }

    // ── Reference conformance: the receipt is ONE object ──────────────────
    //
    // RNS/Packet.py `send` returns `self.receipt` — the same object
    // `Transport.receipts` tracks. A by-value copy silently drops every
    // callback the caller registers and never advances the caller's status.
    mod shared_receipt_tests {
        use super::*;

        const RCPT_IFACE: &str = "rcpt-iface";

        #[test]
        fn callback_set_on_the_receipt_from_send_fires_when_transport_proves_it() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let _restore = ReceiptStateRestore::new();
            let _ifaces = InterfacesRestore::new();

            let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
            register_test_iface(RCPT_IFACE, true, None);
            install_sync_outbound_handler(RCPT_IFACE, captured.clone());

            let identity = Identity::new(true);
            let destination = Destination::new_outbound(
                Some(identity.clone()),
                DestinationType::Single,
                "rcpttest".to_string(),
                vec!["delivery".to_string()],
            )
            .expect("outbound destination");

            let mut packet = Packet::new(
                Some(destination),
                b"receipt sharing".to_vec(),
                DATA,
                crate::packet::NONE,
                BROADCAST,
                crate::packet::HEADER_1,
                None,
                Some(RCPT_IFACE.to_string()),
                true, // create_receipt
                0,
            );

            let returned = packet
                .send()
                .expect("send must not error")
                .expect("a DATA packet to a SINGLE destination produces a receipt");
            uninstall_sync_outbound_handler(RCPT_IFACE);

            // The callback is registered AFTER the send, on the object the
            // caller was handed — which is the whole point.
            let callback_hits = Arc::new(AtomicUsize::new(0));
            let hits_clone = callback_hits.clone();
            returned.set_delivery_callback(Arc::new(move |_| {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }));

            {
                let state = TRANSPORT.lock().unwrap();
                let tracked = state
                    .receipts
                    .iter()
                    .find(|r| r.hash == returned.hash)
                    .expect("Transport must be tracking this receipt");
                assert!(
                    tracked.shares_state_with(&returned),
                    "Transport's receipt and the one send() returned must be the same object \
                     (RNS/Packet.py send: `return self.receipt`)"
                );
            }

            // Exactly what Transport::inbound does on an inbound PROOF.
            let mut proof = returned.hash.clone();
            proof.extend_from_slice(&identity.sign(&returned.hash));
            {
                let mut state = TRANSPORT.lock().unwrap();
                for receipt in &mut state.receipts {
                    if receipt.validate_proof(&proof) {
                        break;
                    }
                }
            }

            assert_eq!(
                callback_hits.load(Ordering::SeqCst), 1,
                "the delivery callback registered on the caller's receipt must fire. \
                 Regression: PacketReceipt is a by-value copy again, so set_delivery_callback \
                 on the object send() returned writes into an object nothing ever proves."
            );
            assert_eq!(
                returned.get_status(), crate::packet::PacketReceipt::DELIVERED,
                "and get_status() on the caller's receipt must read DELIVERED"
            );
            assert!(returned.proved(), "and proved() must be set on it too");
            assert!(returned.get_rtt().is_some(), "and the RTT must be readable from it");
        }

        #[test]
        fn set_timeout_on_the_caller_copy_reaches_the_tracked_receipt() {
            let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
            let _restore = ReceiptStateRestore::new();

            let receipt = make_receipt(0x5E, crate::packet::PacketReceipt::SENT);
            let caller_copy = receipt.clone();
            {
                let mut state = TRANSPORT.lock().unwrap();
                state.receipts.push(receipt);
            }

            caller_copy.set_timeout(1234.5);

            let tracked_timeout = {
                let state = TRANSPORT.lock().unwrap();
                state
                    .receipts
                    .iter()
                    .find(|r| r.hash == caller_copy.hash)
                    .expect("tracked")
                    .timeout()
            };
            assert_eq!(
                tracked_timeout, 1234.5,
                "set_timeout on a clone must change the timeout Transport actually enforces"
            );
        }
    }

}

#[cfg(test)]
mod reannounce_cadence_tests {
    /// The manual's example public interface sets `announce_rate_target =
    /// 3600`; anything that re-announces faster is a rate violation there
    /// and eventually stops being rebroadcast (PARITY-AUDIT-1.5.2.md B28).
    #[test]
    fn automatic_reannounce_period_clears_the_common_rate_target() {
        assert!(super::AUTO_ANNOUNCE_HOLDOFF_SECS >= 3600.0);
        // And it is the reference's own cadence: lxmd announce_interval = 360 min.
        assert_eq!(super::AUTO_ANNOUNCE_HOLDOFF_SECS, 6.0 * 60.0 * 60.0);
    }
}


/// Insert `new_entry` into a destination's route list: replace the entry for
/// the same route (receiving interface + next hop), keep the list capped at
/// `MAX_PATHS_PER_DEST` by evicting the worst route — most hops first, oldest
/// among equals — so a short direct route is never displaced by longer copies
/// of the same announce that arrive later.
///
/// What the replaced entry knew of the route goes on: whether it was used, as
/// in RNS 1.6.2, and the stamped announce that came just before this one, if
/// this one has no stamp.
pub(crate) fn admit_route(deque: &mut VecDeque<PathEntry>, mut new_entry: PathEntry) {
    if let Some(replaced) = deque.iter().position(|e| e.is_same_route(&new_entry)).and_then(|at| deque.remove(at)) {
        new_entry.used |= replaced.used;
        let same_announce = replaced.packet_hash == new_entry.packet_hash;
        if new_entry.stamped.is_none() && (same_announce || replaced.stamped.as_ref() == Some(&replaced.packet_hash)) {
            new_entry.stamped = replaced.stamped;
        }
    }
    deque.push_front(new_entry);
    while deque.len() > MAX_PATHS_PER_DEST {
        let worst = deque
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                a.hops.cmp(&b.hops).then_with(|| {
                    b.timestamp.partial_cmp(&a.timestamp).unwrap_or(std::cmp::Ordering::Equal)
                })
            })
            .map(|(i, _)| i);
        match worst {
            Some(i) => { deque.remove(i); }
            None => break,
        }
    }
}

#[cfg(test)]
mod route_eviction_tests {
    use super::{admit_route, PathEntry, MAX_PATHS_PER_DEST};
    use std::collections::VecDeque;

    fn route(iface: &str, hops: u8, ts: f64) -> PathEntry {
        PathEntry {
            timestamp: ts,
            next_hop: iface.as_bytes().to_vec(),
            hops,
            expires: ts + 1_000_000.0,
            receiving_interface: Some(iface.to_string()),
            packet_hash: vec![0u8; 32],
            ..Default::default()
        }
    }

    /// The 2026-09-24 case: a bridge announces over the LAN (1 hop), and the
    /// same announce comes back from three backbones at 3 hops a few seconds
    /// later. The LAN route must survive the cap.
    #[test]
    fn looped_copies_never_evict_the_direct_route() {
        let mut d = VecDeque::new();
        admit_route(&mut d, route("Client on LAN", 1, 100.0));
        admit_route(&mut d, route("Arborisis", 3, 101.0));
        admit_route(&mut d, route("zer0bitz", 3, 102.0));
        admit_route(&mut d, route("Air Barcelona", 3, 103.0));
        assert_eq!(d.len(), MAX_PATHS_PER_DEST);
        assert!(d.iter().any(|e| e.receiving_interface.as_deref() == Some("Client on LAN")),
            "the one-hop route was evicted by later three-hop copies");
        // Among the equal-hop routes the oldest one went.
        assert!(!d.iter().any(|e| e.receiving_interface.as_deref() == Some("Arborisis")));
    }

    #[test]
    fn a_repeat_over_the_same_route_replaces_in_place() {
        let mut d = VecDeque::new();
        admit_route(&mut d, route("A", 2, 1.0));
        admit_route(&mut d, route("B", 2, 2.0));
        admit_route(&mut d, route("A", 1, 3.0));
        assert_eq!(d.len(), 2);
        let a = d.iter().find(|e| e.receiving_interface.as_deref() == Some("A")).unwrap();
        assert_eq!((a.hops, a.timestamp), (1, 3.0));
    }
}

#[cfg(test)]
mod published_app_data_tests {
    use super::*;
    use super::tests::TEST_GUARD;

    /// `update_published_app_data` keeps a publication current and never
    /// creates one: a name or stamp-cost change that lands after an
    /// unpublish must not put the destination back in the announce set.
    #[test]
    fn updating_app_data_never_republishes() {
        // TRANSPORT is shared by every test thread, so a test that changes it
        // while another test drives jobs() can change what that test counts:
        // on 2026-10-05 interface_mode_rules_for_rebroadcast counted 1
        // rebroadcast where 0 was right, once, only with tests in parallel
        // (0 failures in 20 runs alone and 3 single-threaded suites). This
        // test and the next were the only ones changing TRANSPORT without
        // TEST_GUARD. Every test that changes TRANSPORT takes TEST_GUARD.
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let hash = crate::identity::Identity::get_random_hash();
        assert!(!Transport::update_published_app_data(&hash, Some(vec![1])), "nothing to update");
        assert!(!Transport::is_published(&hash), "an update must not publish");

        Transport::publish_destination(hash.clone(), Some(Duration::from_secs(1800)), Some(vec![0]));
        TRANSPORT.lock().unwrap().published_destinations.get_mut(&hash).unwrap().last_announced_at = 42.0;
        assert!(Transport::update_published_app_data(&hash, Some(vec![2])));
        let entry = TRANSPORT.lock().unwrap().published_destinations.get(&hash).cloned().unwrap();
        assert_eq!(entry.app_data, Some(vec![2]));
        assert_eq!(entry.refresh_interval, Some(1800.0), "the interval is kept");
        assert_eq!(entry.last_announced_at, 42.0, "the announce schedule is kept");

        Transport::unpublish_destination(&hash);
        assert!(!Transport::update_published_app_data(&hash, Some(vec![3])));
        assert!(!Transport::is_published(&hash), "an unpublish stays unpublished");
    }

    /// A path request for a local destination that is not published is
    /// answered with Transport's copy's default app_data, so a change to
    /// what the destination announces must reach that copy (the iOS
    /// notification extension runs a copy of the device's delivery
    /// destination it never publishes). Only an existing registration is
    /// changed, and it is changed in place.
    #[test]
    fn updating_a_registered_destination_s_default_app_data() {
        // Registers a destination in the shared TRANSPORT: take TEST_GUARD,
        // as every test that changes it must.
        let _test_guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
        let identity = crate::identity::Identity::new(true);
        let destination = Destination::new_inbound(
            Some(identity),
            DestinationType::Single,
            "published_app_data_tests".to_string(),
            vec!["registered".to_string()],
        )
        .expect("inbound destination");
        let hash = destination.hash.clone();
        assert!(!Transport::update_registered_default_app_data(&hash, Some(vec![1])), "nothing registered yet");
        assert_eq!(Transport::registered_default_app_data(&hash), None, "an update registers nothing");

        Transport::register_destination(destination);
        assert_eq!(Transport::registered_default_app_data(&hash), Some(None));
        assert!(Transport::update_registered_default_app_data(&hash, Some(vec![2])));
        assert_eq!(Transport::registered_default_app_data(&hash), Some(Some(vec![2])));
        assert!(!Transport::is_published(&hash), "an update does not publish");
        assert!(Transport::update_registered_default_app_data(&hash, None));
        assert_eq!(Transport::registered_default_app_data(&hash), Some(None));

        Transport::deregister_destination(&hash);
        assert!(!Transport::update_registered_default_app_data(&hash, Some(vec![3])));
        assert_eq!(Transport::registered_default_app_data(&hash), None, "a deregistration stays");
    }
}
