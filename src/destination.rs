use crate::identity::{Identity, full_hash, truncated_hash, Token};
use crate::own_announces::own_announces;
use crate::packet::{Packet, LINKREQUEST, DATA, PATH_RESPONSE as PATHRESPONSE, NONE, FLAG_SET, FLAG_UNSET};
use std::collections::HashMap;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use std::sync::{Arc, Mutex};

// Direction constants
pub const DIRECTION_IN: u8 = 0x11;
pub const DIRECTION_OUT: u8 = 0x12;

// Destination type constants
pub const DEST_TYPE_SINGLE: u8 = 0x00;
pub const DEST_TYPE_GROUP: u8 = 0x01;
pub const DEST_TYPE_PLAIN: u8 = 0x02;
pub const DEST_TYPE_LINK: u8 = 0x03;

// Proof strategies
pub const PROVE_NONE: u8 = 0x21;
pub const PROVE_APP: u8 = 0x22;
pub const PROVE_ALL: u8 = 0x23;

// Request policies
pub const ALLOW_NONE: u8 = 0x00;
pub const ALLOW_ALL: u8 = 0x01;
pub const ALLOW_LIST: u8 = 0x02;

/// Write a ratchet file atomically: to `<path>.tmp`, then rename over `path`
/// (the reference's os.replace), so a reader - this process, or another
/// process reading a mirror - never sees a missing or half-written file.
/// (Removing the old file first, as until 2026-09-26, left a moment with no
/// ratchet file at all.)
fn write_ratchet_file_atomically(path: &str, data: &[u8]) -> Result<(), String> {
	let tmp_path = format!("{}.tmp", path);
	std::fs::write(&tmp_path, data)
		.map_err(|e| format!("Failed to write ratchet file {}: {}", tmp_path, e))?;
	std::fs::rename(&tmp_path, path)
		.map_err(|e| format!("Failed to rename ratchet file {} -> {}: {}", tmp_path, path, e))?;
	Ok(())
}

/// The ratchet list as RNS/Destination.py `_persist_ratchets` packs it
/// (`umsgpack.packb(self.ratchets)`): a msgpack array of bin, newest first.
/// This is the data the file's signature covers.
///
/// Until 2026-09-27 this was `rmp_serde::to_vec(&Vec<Vec<u8>>)`, which
/// writes each ratchet as an array of integers: the reference's
/// `_reload_ratchets` then loaded lists of ints, not ratchet keys
/// (CHECK_THESE_THINGS_FIRST.md §11; PARITY-AUDIT-1.5.2.md A30).
/// `unpack_ratchets` still reads those files.
fn pack_ratchets(ratchets: &[Vec<u8>]) -> Result<Vec<u8>, String> {
	let value = rmpv::Value::Array(ratchets.iter().map(|r| rmpv::Value::Binary(r.clone())).collect());
	let mut out = Vec::new();
	rmpv::encode::write_value(&mut out, &value)
		.map_err(|e| format!("Failed to serialize ratchets: {}", e))?;
	Ok(out)
}

/// The ratchet list from the signed data of a ratchet file: an array whose
/// items are bin (the reference, and this stack from 2026-09-27) or arrays
/// of byte-valued integers (this stack before).
fn unpack_ratchets(packed: &[u8]) -> Result<Vec<Vec<u8>>, String> {
	let value = rmpv::decode::read_value(&mut &packed[..])
		.map_err(|e| format!("Failed to deserialize ratchet keys: {}", e))?;
	let items = value.as_array().ok_or("Ratchet keys are not an array")?;
	items
		.iter()
		.map(|item| match item {
			rmpv::Value::Binary(b) => Ok(b.clone()),
			rmpv::Value::Array(ints) => ints
				.iter()
				.map(|n| n.as_u64().filter(|n| *n <= 255).map(|n| n as u8)
					.ok_or_else(|| "Ratchet key array holds a non-byte".to_string()))
				.collect(),
			other => Err(format!("Ratchet key is neither bin nor a byte array: {}", other)),
		})
		.collect()
}

/// The ratchet file: {"signature": bin, "ratchets": bin} in the reference's
/// key order, so the file is byte for byte the one Python would write.
fn pack_ratchet_file(signature: &[u8], packed_ratchets: &[u8]) -> Result<Vec<u8>, String> {
	let value = rmpv::Value::Map(vec![
		(rmpv::Value::from("signature"), rmpv::Value::Binary(signature.to_vec())),
		(rmpv::Value::from("ratchets"), rmpv::Value::Binary(packed_ratchets.to_vec())),
	]);
	let mut out = Vec::new();
	rmpv::encode::write_value(&mut out, &value)
		.map_err(|e| format!("Failed to serialize persisted ratchets: {}", e))?;
	Ok(out)
}

/// (signature, signed ratchet data) from a ratchet file, in either key order.
fn unpack_ratchet_file(file_data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
	let value = rmpv::decode::read_value(&mut &file_data[..])
		.map_err(|e| format!("Failed to deserialize ratchet file: {}", e))?;
	let map = value.as_map().ok_or("Ratchet file is not a map")?;
	let field = |name: &str| -> Option<Vec<u8>> {
		map.iter()
			.find(|(k, _)| k.as_str() == Some(name))
			.and_then(|(_, v)| v.as_slice())
			.map(|b| b.to_vec())
	};
	let signature = field("signature").ok_or("Missing signature in ratchet file")?;
	let packed = field("ratchets").ok_or("Missing ratchets in ratchet file")?;
	Ok((signature, packed))
}

/// Ratchet state shared by every clone of one destination: see
/// `Destination::ratchet_shared`. `generation` counts the rotations made by
/// any clone since `enable_ratchets`. Opaque outside this module.
#[derive(Default)]
pub struct SharedRatchetState {
	ratchets: Option<Vec<Vec<u8>>>,
	latest_ratchet_time: u64,
	generation: u64,
}

// Ratchet settings
pub const RATCHET_COUNT: usize = 512;
pub const RATCHET_INTERVAL: u64 = 30 * 60; // 30 minutes in seconds
pub const PR_TAG_WINDOW: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationType {
	Single = 0x00,
	Group = 0x01,
	Plain = 0x02,
	Link = 0x03,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
	IN = 0x11,
	OUT = 0x12,
}

impl Default for DestinationType {
	fn default() -> Self {
		DestinationType::Plain
	}
}

/// Type aliases for callback functions
pub type PacketCallback = Box<dyn Fn(&[u8], &Packet) + Send>;
pub type LinkEstablishedCallback = Box<dyn Fn(&crate::link::Link) + Send>;
pub type ProofRequestedCallback = Box<dyn Fn(&Packet) -> bool + Send>;
pub type RequestHandlerCallback = Arc<dyn Fn(&str, &[u8], &[u8], Option<&Identity>, Option<&crate::link::LinkHandle>, f64) -> Vec<u8> + Send + Sync>;

/// What a proven request handler answers (`register_proven_request_handler`).
pub enum ProvenAnswer {
	/// No response at all, as RNS/Link.py sends none when the generator
	/// returns None.
	None,
	/// An ordinary response: one RESPONSE packet when it fits the link MDU,
	/// a Resource otherwise (RNS/Link.py handle_request).
	Plain(Vec<u8>),
	/// A response that goes as a Resource whatever its size, so that the
	/// requester's proof of it is seen, compressed only when the handler was
	/// registered with `auto_compress` (as RNS/Link.py handle_request does
	/// for a response Resource). `concluded` fires exactly once: `true`
	/// when the requester proved the whole response, `false` when the
	/// transfer failed or could not start. On the wire it is the form
	/// RNS/Link.py already uses for a response over the MDU, which every
	/// receiver takes at any size; Python RNS gives a handler no such hook,
	/// so this adds to the reference without departing from it
	/// (PULL-PROOF-DESIGN.md: rfed keeps a pulled page until it is proven).
	Proven {
		data: Vec<u8>,
		concluded: Arc<dyn Fn(bool) + Send + Sync>,
	},
}

pub type ProvenRequestHandlerCallback = Arc<dyn Fn(&str, &[u8], &[u8], Option<&Identity>, Option<&crate::link::LinkHandle>, f64) -> ProvenAnswer + Send + Sync>;

#[derive(Clone)]
pub struct RequestHandler {
	pub path: String,
	pub allow_policy: u8,
	pub allowed_list: Option<Vec<Vec<u8>>>,
	pub auto_compress: bool,
	pub callback: Option<RequestHandlerCallback>,
	/// Set instead of `callback` by `register_proven_request_handler`.
	pub proven_callback: Option<ProvenRequestHandlerCallback>,
}

#[derive(Clone, Default)]
pub struct Callbacks {
	pub packet: Option<Arc<dyn Fn(&[u8], &Packet) + Send + Sync>>,
	pub link_established: Option<Arc<dyn Fn(crate::link::LinkHandle) + Send + Sync>>,
	pub proof_requested: Option<Arc<dyn Fn(&Packet) -> bool + Send + Sync>>,
}

#[derive(Clone, Debug, Default)]
pub struct LinkInfo {
	pub rtt: Option<f64>,
	pub traffic_timeout_factor: f64,
	pub status_closed: bool,
	pub mtu: Option<usize>,
	pub attached_interface: Option<String>,
}

pub struct Destination {
	pub hash: Vec<u8>,
	pub hexhash: String,
	pub name_hash: Vec<u8>,
	pub dest_type: DestinationType,
	pub direction: Direction,
	pub identity: Option<Identity>,
	pub latest_ratchet_id: Option<Vec<u8>>,
	pub link: Option<LinkInfo>,
	pub name: String,
	pub app_name: String,
	pub aspects: Vec<String>,
	pub mtu: usize,
	pub proof_strategy: u8,
	pub accept_link_requests: bool,
	pub ratchets: Option<Vec<Vec<u8>>>,
	pub latest_ratchet_time: u64,
	pub ratchet_interval: u64,
	pub retained_ratchets: usize,
	pub path_responses: HashMap<Vec<u8>, (u64, Vec<u8>)>, // (timestamp, announce_data)
	pub default_app_data: Option<Vec<u8>>,
	pub ratchets_path: Option<String>,
	/// DEPARTURE from RNS/Destination.py (which has neither): a second file
	/// that receives the identical signed ratchet file after every write of
	/// `ratchets_path`. Off (`None`) by default. Used only by the Retichat iOS
	/// app, whose Notification Service Extension runs a second stack with the
	/// same identity and decrypts with the ratchets this mirror carries. See
	/// `set_ratchets_mirror_path` and PARITY-AUDIT-1.5.2.md A29.
	pub ratchets_mirror_path: Option<String>,
	/// DEPARTURE from RNS/Destination.py: a read-only ("frozen") ratchet
	/// list. While set, `rotate_ratchets` never generates a ratchet and the
	/// ratchet file is never written; announces carry the existing newest
	/// ratchet and decryption still reloads the file on a miss. Off by
	/// default. Used only by the Retichat iOS Notification Service Extension,
	/// whose ratchets belong to the app. See `set_ratchets_frozen`.
	pub ratchets_frozen: bool,
	/// Whether its announces carry a network stamp, where this process makes
	/// them (`crate::network_stamps`). On by default.
	pub stamps_announces: bool,
	/// Whether a path request that came without a stamp is answered without
	/// one: for a destination that programs look for which can't read an
	/// announce with a stamp. Off by default, since an RNS 1.5 node takes the
	/// stamp off a request it passes on, and an RNS 1.6 device behind it would
	/// drop the answer.
	pub answers_as_asked: bool,
	/// The ratchet state every clone of this destination shares (Python has
	/// one live Destination object; Rust clones it into the router, into
	/// Transport's registered copy and into the copies Transport announces
	/// with its lock released). A rotation takes this lock, first adopts a
	/// rotation another clone made since this clone last synced, and
	/// persists under it, so no two clones rotate from the same stale list
	/// and ratchet file writes never interleave. Created by
	/// `enable_ratchets`; shared by `Clone`.
	pub ratchet_shared: Arc<Mutex<SharedRatchetState>>,
	/// The `SharedRatchetState::generation` this copy's `ratchets` were last
	/// synced with (see `ratchet_shared`).
	pub ratchet_generation: u64,
	pub enforce_ratchets: bool,
	pub callbacks: Callbacks,
	pub request_handlers: HashMap<Vec<u8>, RequestHandler>,
	/// RNS/Destination.py set_max_request_size(): requests larger than this
	/// (packet or Resource) are ignored before any handler runs. `None`
	/// means unlimited, as upstream. Read by the link at request time from
	/// the destination it was accepted on, so set it before links exist.
	pub max_request_size: Option<usize>,
	pub links: Vec<crate::link::Link>,
	// GROUP destination fields
	pub prv_bytes: Option<Vec<u8>>,  // Symmetric key for GROUP destinations
	pub token: Arc<Mutex<Option<Token>>>,  // Token for GROUP encryption
}

impl Clone for Destination {
	fn clone(&self) -> Self {
		Destination {
			hash: self.hash.clone(),
			hexhash: self.hexhash.clone(),
			name_hash: self.name_hash.clone(),
			dest_type: self.dest_type,
			direction: self.direction,
			identity: self.identity.clone(),
			latest_ratchet_id: self.latest_ratchet_id.clone(),
			link: self.link.clone(),
			name: self.name.clone(),
			app_name: self.app_name.clone(),
			aspects: self.aspects.clone(),
			mtu: self.mtu,
			proof_strategy: self.proof_strategy,
			accept_link_requests: self.accept_link_requests,
			ratchets: self.ratchets.clone(),
			latest_ratchet_time: self.latest_ratchet_time,
			ratchet_interval: self.ratchet_interval,
			retained_ratchets: self.retained_ratchets,
			path_responses: self.path_responses.clone(),
			default_app_data: self.default_app_data.clone(),
			ratchets_path: self.ratchets_path.clone(),
			ratchets_mirror_path: self.ratchets_mirror_path.clone(),
			ratchets_frozen: self.ratchets_frozen,
			stamps_announces: self.stamps_announces,
			answers_as_asked: self.answers_as_asked,
			ratchet_shared: Arc::clone(&self.ratchet_shared),
			ratchet_generation: self.ratchet_generation,
			enforce_ratchets: self.enforce_ratchets,
			callbacks: self.callbacks.clone(),
			request_handlers: self.request_handlers.clone(),
			max_request_size: self.max_request_size,
			links: self.links.clone(),
			prv_bytes: self.prv_bytes.clone(),
			token: Arc::clone(&self.token),
		}
	}
}

impl std::fmt::Debug for Destination {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("Destination")
			.field("hash", &self.hexhash)
			.field("dest_type", &self.dest_type)
			.field("direction", &self.direction)
			.field("name", &self.name)
			.field("mtu", &self.mtu)
			.field("proof_strategy", &self.proof_strategy)
			.field("identity", &"<non-Debug>")
			.finish()
	}
}

impl Default for Destination {
	fn default() -> Self {
		Destination {
			hash: Vec::new(),
			hexhash: String::new(),
			name_hash: Vec::new(),
			dest_type: DestinationType::Plain,
			direction: Direction::OUT,
			identity: None,
			latest_ratchet_id: None,
			link: None,
			name: String::new(),
			app_name: String::new(),
			aspects: Vec::new(),
			mtu: crate::reticulum::MTU,
			proof_strategy: PROVE_NONE,
			accept_link_requests: true,
			ratchets: None,
			latest_ratchet_time: 0,
			ratchet_interval: RATCHET_INTERVAL,
			retained_ratchets: RATCHET_COUNT,
			path_responses: HashMap::new(),
			default_app_data: None,
			ratchets_path: None,
			ratchets_mirror_path: None,
			ratchets_frozen: false,
			stamps_announces: true,
			answers_as_asked: false,
			ratchet_shared: Arc::new(Mutex::new(SharedRatchetState::default())),
			ratchet_generation: 0,
			enforce_ratchets: false,
			callbacks: Callbacks::default(),
			request_handlers: HashMap::new(),
			max_request_size: None,
			links: Vec::new(),
			prv_bytes: None,
			token: Arc::new(Mutex::new(None)),
		}
	}
}

impl Destination {
	/// Expand a destination name from app_name and aspects
	pub fn expand_name(identity_hexhash: Option<&str>, app_name: &str, aspects: &[&str]) -> String {
		if app_name.contains('.') {
			panic!("Dots can't be used in app names");
		}
		
		let mut name = app_name.to_string();
		for aspect in aspects {
			if aspect.contains('.') {
				panic!("Dots can't be used in aspects");
			}
			name.push('.');
			name.push_str(aspect);
		}
		
		if let Some(hash) = identity_hexhash {
			name.push('.');
			name.push_str(hash);
		}
		
		name
	}
	
	/// Calculate the hash for a destination
	pub fn hash(identity_hash: Option<&[u8]>, app_name: &str, aspects: &[&str]) -> Vec<u8> {
		let name_for_hash = Self::expand_name(None, app_name, aspects);
		let name_hash = full_hash(name_for_hash.as_bytes());
		let name_hash_truncated = &name_hash[..crate::identity::NAME_HASH_LENGTH / 8];
		
		let mut addr_hash_material = name_hash_truncated.to_vec();
		if let Some(identity) = identity_hash {
			addr_hash_material.extend_from_slice(identity);
		}
		
		let full_hash_result = full_hash(&addr_hash_material);
		full_hash_result[..crate::reticulum::TRUNCATED_HASHLENGTH / 8].to_vec()
	}
	
	/// Extract app_name and aspects from a full destination name
	pub fn app_and_aspects_from_name(name: &str) -> (String, Vec<String>) {
		let parts: Vec<&str> = name.split('.').collect();
		if parts.is_empty() {
			return (String::new(), Vec::new());
		}
		
		let app_name = parts[0].to_string();
		let aspects = parts[1..].iter().map(|s| s.to_string()).collect();
		(app_name, aspects)
	}
	
	/// Calculate hash from name and identity
	pub fn hash_from_name_and_identity(name: &str, identity: Option<&Identity>) -> Vec<u8> {
		let (app_name, aspects) = Self::app_and_aspects_from_name(name);
		let aspect_strs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
		let identity_bytes = identity.and_then(|i| i.hash.as_ref().map(|h| h.as_slice()));
		Self::hash(identity_bytes, &app_name, &aspect_strs)
	}

	/// Resolve a destination hash to a fully constructed outbound `Destination`.
	///
	/// Recalls the public key from the known-destination store, handles the
	/// X25519/Ed25519 key-order swap if needed, and returns a `Destination`
	/// whose hash matches the requested `dest_hash`.
	///
	/// Failing closed here is critical: if a recalled public key does not
	/// actually derive the requested destination hash, forcing the hash onto the
	/// constructed `Destination` would emit ciphertext for one key while labeling
	/// it as a different destination hash. The receiver then cannot decrypt the
	/// message, but the propagated blob still looks well-formed on the wire.
	pub fn from_destination_hash(
		dest_hash: &[u8],
		app_name: &str,
		aspects: &[&str],
	) -> Result<Self, String> {
		let public_key = Identity::recall_public_key(dest_hash)
			.ok_or("Destination public key not found in known destinations")?;

		// Try both the original and byte-swapped key order.
		// The known-destination store may record keys in either
		// [enc|sign] or [sign|enc] order depending on source.
		let mut swapped = public_key.clone();
		if swapped.len() == 64 {
			let (left, right) = swapped.split_at_mut(32);
			left.swap_with_slice(right);
		}

		let candidates = [&public_key, &swapped];
		for candidate in &candidates {
			if let Ok(identity) = Identity::from_public_key(candidate) {
				if let Ok(dest) = Self::new_outbound(
					Some(identity),
					DestinationType::Single,
					app_name.to_string(),
					aspects.iter().map(|s| s.to_string()).collect(),
				) {
					if dest.hash == dest_hash {
						return Ok(dest);
					}
				}
			}
		}

		Err(format!(
			"Recalled public key did not match destination hash {} for {}.{}",
			crate::hexrep(dest_hash, false),
			app_name,
			aspects.join(".")
		))
	}
	
	/// Create a new outbound destination
	pub fn new_outbound(
		identity: Option<Identity>,
		dest_type: DestinationType,
		app_name: String,
		aspects: Vec<String>,
	) -> Result<Self, String> {
		// Validate inputs
		if app_name.contains('.') {
			return Err("Dots can't be used in app names".to_string());
		}
		
		if dest_type != DestinationType::Plain && identity.is_none() {
			return Err("Can't create outbound SINGLE/GROUP/LINK destination without an identity".to_string());
		}
		
		if dest_type == DestinationType::Plain && identity.is_some() {
			return Err("Selected destination type PLAIN cannot hold an identity".to_string());
		}
		
		let identity_hash = if dest_type != DestinationType::Plain {
			Some(
				identity
					.as_ref()
					.and_then(|i| i.hash.as_ref())
					.ok_or("Identity hash not available")?
					.clone(),
			)
		} else {
			None
		};
		// Build name
		let identity_hexhash = identity_hash.as_ref().map(|hash| {
			hash
				.iter()
				.map(|b| format!("{:02x}", b))
				.collect::<Vec<_>>()
				.join("")
		});
		let aspect_strs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
		let name = Self::expand_name(identity_hexhash.as_deref(), &app_name, &aspect_strs);
		
		// Calculate name_hash
		let name_without_identity = Self::expand_name(None, &app_name, &aspect_strs);
		let name_hash_result = full_hash(name_without_identity.as_bytes());
		let name_hash_length = crate::identity::NAME_HASH_LENGTH / 8;
		let name_hash = name_hash_result[..name_hash_length].to_vec();
		
		// Calculate destination hash
		let hash = Self::hash(identity_hash.as_deref(), &app_name, &aspect_strs);
		let hexhash = hash.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join("");
		
		Ok(Destination {
			hash,
			hexhash,
			name_hash,
			dest_type,
			direction: Direction::OUT,
			identity,
			name,
			app_name,
			aspects,
			mtu: crate::reticulum::MTU,
			proof_strategy: PROVE_NONE,
			accept_link_requests: true,
			latest_ratchet_id: None,
			link: None,
			ratchets: None,
			latest_ratchet_time: 0,
			ratchet_interval: RATCHET_INTERVAL,
			retained_ratchets: RATCHET_COUNT,
			path_responses: HashMap::new(),
			default_app_data: None,
			ratchets_path: None,
			ratchets_mirror_path: None,
			ratchets_frozen: false,
			stamps_announces: true,
			answers_as_asked: false,
			ratchet_shared: Arc::new(Mutex::new(SharedRatchetState::default())),
			ratchet_generation: 0,
			enforce_ratchets: false,
			callbacks: Callbacks::default(),
			request_handlers: HashMap::new(),
			max_request_size: None,
			links: Vec::new(),
			prv_bytes: None,
			token: Arc::new(Mutex::new(None)),
		})
	}

	/// Create an inbound destination (for receiving packets on a specific hash)
	pub fn new_inbound(
		identity: Option<Identity>,
		dest_type: DestinationType,
		app_name: String,
		aspects: Vec<String>,
	) -> Result<Self, String> {
		// Validate inputs
		if app_name.contains('.') {
			return Err("Dots can't be used in app names".to_string());
		}
		
		// RNS/Destination.py __init__: an IN destination of any type but
		// PLAIN created without an identity gets a fresh one, and its hexhash
		// becomes the last aspect.
		let mut aspects = aspects;
		let identity = if dest_type != DestinationType::Plain && identity.is_none() {
			let minted = Identity::new(true);
			if let Some(hash) = minted.hash.as_ref() {
				aspects.push(crate::hexrep(hash, false));
			}
			Some(minted)
		} else {
			identity
		};
		
		if dest_type == DestinationType::Plain && identity.is_some() {
			return Err("Selected destination type PLAIN cannot hold an identity".to_string());
		}
		
		let identity_hash = if dest_type != DestinationType::Plain {
			Some(
				identity
					.as_ref()
					.and_then(|i| i.hash.as_ref())
					.ok_or("Identity hash not available")?
					.clone(),
			)
		} else {
			None
		};
		// Build name
		let identity_hexhash = identity_hash.as_ref().map(|hash| {
			hash
				.iter()
				.map(|b| format!("{:02x}", b))
				.collect::<Vec<_>>()
				.join("")
		});
		let aspect_strs: Vec<&str> = aspects.iter().map(|s| s.as_str()).collect();
		let name = Self::expand_name(identity_hexhash.as_deref(), &app_name, &aspect_strs);
		
		// Calculate name_hash
		let name_without_identity = Self::expand_name(None, &app_name, &aspect_strs);
		let name_hash_result = full_hash(name_without_identity.as_bytes());
		let name_hash_length = crate::identity::NAME_HASH_LENGTH / 8;
		let name_hash = name_hash_result[..name_hash_length].to_vec();
		
		// Calculate destination hash
		let hash = Self::hash(identity_hash.as_deref(), &app_name, &aspect_strs);
		let hexhash = hash.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join("");
		
		Ok(Destination {
			hash,
			hexhash,
			name_hash,
			dest_type,
			direction: Direction::IN,
			identity,
			name,
			app_name,
			aspects,
			mtu: crate::reticulum::MTU,
			proof_strategy: PROVE_NONE,
			accept_link_requests: true,
			latest_ratchet_id: None,
			link: None,
			ratchets: None,
			latest_ratchet_time: 0,
			ratchet_interval: RATCHET_INTERVAL,
			retained_ratchets: RATCHET_COUNT,
			path_responses: HashMap::new(),
			default_app_data: None,
			ratchets_path: None,
			ratchets_mirror_path: None,
			ratchets_frozen: false,
			stamps_announces: true,
			answers_as_asked: false,
			ratchet_shared: Arc::new(Mutex::new(SharedRatchetState::default())),
			ratchet_generation: 0,
			enforce_ratchets: false,
			callbacks: Callbacks::default(),
			request_handlers: HashMap::new(),
			max_request_size: None,
			links: Vec::new(),
			prv_bytes: None,
			token: Arc::new(Mutex::new(None)),
		})
	}
	
	/// Check if destination accepts link requests
	pub fn accepts_links(&self) -> bool {
		self.accept_link_requests
	}
	
	/// Set whether destination accepts link requests
	pub fn set_accept_links(&mut self, accept: bool) {
		self.accept_link_requests = accept;
	}
	
	/// Register callback for when a link is established
	pub fn set_link_established_callback(
		&mut self,
		callback: Option<Arc<dyn Fn(crate::link::LinkHandle) + Send + Sync>>,
	) {
		self.callbacks.link_established = callback;
	}
	
	/// Register callback for when a packet is received
	pub fn set_packet_callback(&mut self, callback: Option<Arc<dyn Fn(&[u8], &Packet) + Send + Sync>>) {
		self.callbacks.packet = callback;
	}
	
	/// Register callback for when proof is requested
	pub fn set_proof_requested_callback(&mut self, callback: Option<Arc<dyn Fn(&Packet) -> bool + Send + Sync>>) {
		self.callbacks.proof_requested = callback;
	}
	
	/// Set the proof strategy for this destination
	pub fn set_proof_strategy(&mut self, strategy: u8) -> Result<(), String> {
		match strategy {
			PROVE_NONE | PROVE_APP | PROVE_ALL => {
				self.proof_strategy = strategy;
				Ok(())
			}
			_ => Err(format!("Invalid proof strategy: {}", strategy)),
		}
	}
	
	/// Register a request handler for a path
	pub fn register_request_handler(
		&mut self,
		path: String,
		callback: Option<RequestHandlerCallback>,
		allow: u8,
		allowed_list: Option<Vec<Vec<u8>>>,
		auto_compress: bool,
	) -> Result<(), String> {
		// Validate allow policy
		match allow {
			ALLOW_NONE | ALLOW_ALL | ALLOW_LIST => {}
			_ => return Err(format!("Invalid allow policy: {}", allow)),
		}
		
		let path_hash = truncated_hash(path.as_bytes());
		self.request_handlers.insert(path_hash, RequestHandler {
			path,
			allow_policy: allow,
			allowed_list,
			auto_compress,
			callback,
			proven_callback: None,
		});
		
		Ok(())
	}
	
	/// Register a request handler whose answer can be a `ProvenAnswer::Proven`:
	/// a response sent as a Resource whatever its size, whose `concluded`
	/// says whether the requester proved it. Allow policy as
	/// `register_request_handler`.
	pub fn register_proven_request_handler(
		&mut self,
		path: String,
		callback: ProvenRequestHandlerCallback,
		allow: u8,
		allowed_list: Option<Vec<Vec<u8>>>,
		auto_compress: bool,
	) -> Result<(), String> {
		match allow {
			ALLOW_NONE | ALLOW_ALL | ALLOW_LIST => {}
			_ => return Err(format!("Invalid allow policy: {}", allow)),
		}

		let path_hash = truncated_hash(path.as_bytes());
		self.request_handlers.insert(path_hash, RequestHandler {
			path,
			allow_policy: allow,
			allowed_list,
			auto_compress,
			callback: None,
			proven_callback: Some(callback),
		});

		Ok(())
	}

	/// Deregister a request handler for a path
	/// RNS/Destination.py set_max_request_size(). `None` removes the limit.
	pub fn set_max_request_size(&mut self, max_request_size: Option<usize>) {
		self.max_request_size = max_request_size;
	}

	pub fn deregister_request_handler(&mut self, path: &str) -> bool {
		let path_hash = truncated_hash(path.as_bytes());
		self.request_handlers.remove(&path_hash).is_some()
	}
	
	/// Announce this destination on the network
	/// Only SINGLE destinations with IN direction can be announced
	pub fn announce(
		&mut self,
		app_data: Option<&[u8]>,
		path_response: bool,
		attached_interface: Option<String>,
		tag: Option<Vec<u8>>,
		send: bool,
	) -> Result<Option<Packet>, String> {
		// Only SINGLE, IN destinations can announce
		if self.dest_type != DestinationType::Single {
			return Err("Only SINGLE destination types can be announced".to_string());
		}
		if self.direction != Direction::IN {
			return Err("Only IN destination types can be announced".to_string());
		}
		
		// Clean up stale path responses (older than PR_TAG_WINDOW seconds)
		let now = SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.map(|d| d.as_secs())
			.unwrap_or(0);
		
		self.path_responses.retain(|_, (timestamp, _)| now - *timestamp < PR_TAG_WINDOW);
		
		// Check for cached announce data if this is a path response with a tag
		let announce_data = if path_response && tag.is_some() {
			if let Some(cached) = tag.as_ref().and_then(|t| self.path_responses.get(t)) {
				// Use cached announce data
				crate::log(&format!("Using cached announce data for answering path request with tag {}", 
					crate::hexrep(tag.as_ref().unwrap(), true)), crate::LOG_EXTREME, false, false);
				cached.1.clone()
			} else {
				// Generate new announce data
				self.generate_announce_data(app_data, now, tag.clone())?
			}
		} else if path_response {
			self.generate_announce_data(app_data, now, tag.clone())?
		} else if let Some(last) = attached_interface.as_deref().and_then(|name| self.announce_to_repeat(app_data, name)) {
			// The other connections have this one: the same on all of them,
			// as RNS sends it, counts once at a node that hears it from several.
			last
		} else {
			self.new_announce(app_data)?
		};

		let mut packet = self.announce_packet(announce_data, path_response, attached_interface)?;
		if send {
			packet.send()?;
			Ok(None)
		} else {
			Ok(Some(packet))
		}
	}

	/// Announces on each of `interfaces`, the same announce on all of them, as
	/// RNS sends it. It is the last one again where none of them has that. The
	/// error names the interfaces it couldn't be sent on.
	pub fn announce_on(&mut self, app_data: Option<&[u8]>, interfaces: &[String]) -> Result<(), String> {
		let last: Option<Vec<Vec<u8>>> = interfaces.iter().map(|name| self.announce_to_repeat(app_data, name)).collect();
		let data = match last.and_then(|mut last| last.pop()) {
			Some(last) => last,
			None if interfaces.is_empty() => return Ok(()),
			None => self.new_announce(app_data)?,
		};
		let mut unsent = Vec::new();
		for name in interfaces {
			let sent = self.announce_packet(data.clone(), false, Some(name.clone())).and_then(|mut packet| packet.send().map(|_| ()));
			if let Err(e) = sent {
				unsent.push(format!("{name}: {e}"));
			}
		}
		if unsent.is_empty() { Ok(()) } else { Err(unsent.join(", ")) }
	}

	/// The data of a new announce, noted as the last one made.
	fn new_announce(&mut self, app_data: Option<&[u8]>) -> Result<Vec<u8>, String> {
		let now = crate::transport::now();
		let data = self.generate_announce_data(app_data, now as u64, None)?;
		own_announces().made(&self.hash, &data, self.announces_ratchet(), now);
		Ok(data)
	}

	/// The announce packet with `announce_data`, for `attached_interface` or
	/// for all of them.
	fn announce_packet(&self, announce_data: Vec<u8>, path_response: bool, attached_interface: Option<String>) -> Result<Packet, String> {
		// Determine context and context_flag
		let identity = self.identity.as_ref()
			.ok_or("Cannot announce destination without identity")?;
		let _public_key = identity.get_public_key()?;
		
		let context = if path_response { PATHRESPONSE } else { NONE };
		// The context_flag indicates whether the announce contains a ratchet.
		// We must check the ratchets field directly rather than inferring
		// from announce_data length, because app_data can also increase
		// the length and would be misidentified as a ratchet.
		let context_flag = if self.announces_ratchet() { FLAG_SET } else { FLAG_UNSET };
		
		Ok(Packet::new(
			Some(self.clone()),
			announce_data,
			crate::packet::ANNOUNCE,
			context,
			crate::transport::BROADCAST,
			crate::packet::HEADER_1,
			None, // transport_id
			attached_interface,
			false, // create_receipt
			context_flag,
		))
	}
	
	/// The last announce of this destination, if `interface` is to carry that
	/// rather than a new one with `app_data` (crate::own_announces).
	pub(crate) fn announce_to_repeat(&self, app_data: Option<&[u8]>, interface: &str) -> Option<Vec<u8>> {
		let says = self.announce_says(app_data).ok()?;
		own_announces().to_repeat(&self.hash, &says, self.announces_ratchet(), interface, crate::transport::now())
	}

	/// When `interface` carried the last announce, if its node has that one
	/// still and a new one with `app_data` would say the same.
	pub(crate) fn announce_carried_at(&self, app_data: Option<&[u8]>, interface: &str) -> Option<f64> {
		let says = self.announce_says(app_data).ok()?;
		own_announces().carried_at(&self.hash, &says, self.announces_ratchet(), interface, crate::transport::now())
	}

	fn announces_ratchet(&self) -> bool {
		self.ratchets.as_ref().is_some_and(|ratchets| !ratchets.is_empty())
	}

	/// What an announce says: `app_data`, or else the default one, and after it
	/// the network stamp, if this destination has one.
	fn announce_says(&self, app_data: Option<&[u8]>) -> Result<Vec<u8>, String> {
		let mut says = app_data.or(self.default_app_data.as_deref()).unwrap_or_default().to_vec();
		if self.stamps_announces {
			let identity = self.identity.as_ref().ok_or("Cannot announce destination without identity")?;
			if let Some(extension) = crate::network_stamps::announce_extension(&self.hash, &identity.get_public_key()?, &self.name_hash) {
				says.extend_from_slice(&extension);
			}
		}
		Ok(says)
	}

	/// Generate announce data (helper for announce method)
	fn generate_announce_data(
		&mut self,
		app_data: Option<&[u8]>,
		now: u64,
		tag: Option<Vec<u8>>,
	) -> Result<Vec<u8>, String> {
		let announce_app_data = self.announce_says(app_data)?;

		// Build announce data
		// Format: public_key + name_hash + random_hash + ratchet + signature + app_data
		let mut ratchet_bytes = Vec::new();
		
		// Rotate ratchets if enabled
		if self.ratchets.is_some() {
			self.rotate_ratchets()?;
			// Get the latest ratchet public bytes
			if let Some(ratchets) = &self.ratchets {
				if !ratchets.is_empty() {
					ratchet_bytes = crate::identity::Identity::ratchet_public_bytes(&ratchets[0])?;
					let _ = crate::identity::Identity::remember_ratchet(&self.hash, &ratchet_bytes);
				}
			}
		}
		
		let identity = self.identity.as_ref()
			.ok_or("Cannot announce destination without identity")?;
		let public_key = identity.get_public_key()?;
		
		// Generate random hash: 5 random bytes + 5 bytes timestamp
		let random_bytes = crate::identity::get_random_hash();
		let mut random_hash = random_bytes[..5].to_vec();
		let timestamp_bytes = (now as u64).to_be_bytes();
		random_hash.extend_from_slice(&timestamp_bytes[3..8]); // Last 5 bytes
		
		// Build signed_data: hash + public_key + name_hash + random_hash + ratchet + app_data
		let mut signed_data = Vec::new();
		signed_data.extend_from_slice(&self.hash);
		signed_data.extend_from_slice(&public_key);
		signed_data.extend_from_slice(&self.name_hash);
		signed_data.extend_from_slice(&random_hash);
		signed_data.extend_from_slice(&ratchet_bytes);
		if !announce_app_data.is_empty() {
			signed_data.extend_from_slice(&announce_app_data);
		}
		
		// Sign the data
		let signature = identity.sign(&signed_data);

		// Build announce_data: public_key + name_hash + random_hash + ratchet + signature + app_data
		let mut announce_data = Vec::new();
		announce_data.extend_from_slice(&public_key);
		announce_data.extend_from_slice(&self.name_hash);
		announce_data.extend_from_slice(&random_hash);
		announce_data.extend_from_slice(&ratchet_bytes);
		announce_data.extend_from_slice(&signature);
		if !announce_app_data.is_empty() {
			announce_data.extend_from_slice(&announce_app_data);
		}
		
		// Cache the announce data with tag
		if let Some(tag_bytes) = tag {
			self.path_responses.insert(tag_bytes, (now, announce_data.clone()));
		}
		
		Ok(announce_data)
	}
	
	/// Handle incoming packet
	pub fn receive(&mut self, packet: &Packet) -> Result<bool, String> {
		if packet.packet_type == LINKREQUEST {
			// Handle link request with plaintext data
			self.incoming_link_request(&packet.data, packet)?;
			Ok(true)
		} else {
			// Decrypt packet data
			let _plaintext = self.decrypt(&packet.data)?;

			// RNS/Destination.py receive(): a DATA packet reaches the packet
			// callback whatever its context. Requests exist only on links
			// (Link.py handle_request); until 2026-09-22 a REQUEST-context
			// packet was intercepted here and dispatched with the hex of the
			// path hash as the path, no remote identity, and no allow check.
			// Update ratchet ID if present
			if let Some(ratchet_id) = &packet.ratchet_id {
				self.latest_ratchet_id = Some(ratchet_id.clone());
			}
			
			// Handle DATA packets
			if packet.packet_type == DATA {
				if let Some(callback) = self.callbacks.packet.clone() {
					let plaintext = _plaintext.clone();
					let packet_clone = packet.clone();
					thread::spawn(move || {
						callback(&plaintext, &packet_clone);
					});
				}
				return Ok(true);
			}
			
			Ok(false)
		}
	}

	/// Handle incoming link request
	pub fn incoming_link_request(&mut self, _data: &[u8], _packet: &Packet) -> Result<(), String> {
		if !self.accept_link_requests {
			crate::log(&format!("[DEST] incoming_link_request: REJECTED accept_link_requests=false dest={}", crate::hexrep(&self.hash, false)), crate::LOG_NOTICE, false, false);
			return Ok(());
		}

		// Duplicate LINKREQUESTs for the same link_id can arrive via multiple relays.
		// Ignore duplicates while a live link with this id is already tracked.
		let requested_link_id = crate::link::link_id_from_lr_packet(_packet);
		if self.links.iter().any(|l| l.link_id == requested_link_id && l.status != crate::link::STATE_CLOSED) {
			crate::log(
				&format!(
					"[DEST] incoming_link_request: duplicate suppressed link_id={} dest={}",
					crate::hexrep(&requested_link_id, false),
					crate::hexrep(&self.hash, false)
				),
				crate::LOG_NOTICE,
				false,
				false,
			);
			return Ok(());
		}

		if crate::link::get_runtime_link_handle(&requested_link_id).is_some() {
			crate::log(
				&format!(
					"[DEST] incoming_link_request: runtime duplicate suppressed link_id={} dest={}",
					crate::hexrep(&requested_link_id, false),
					crate::hexrep(&self.hash, false)
				),
				crate::LOG_NOTICE,
				false,
				false,
			);
			return Ok(());
		}
		
		crate::log(&format!("[DEST] incoming_link_request: data_len={} dest={}", _data.len(), crate::hexrep(&self.hash, false)), crate::LOG_NOTICE, false, false);
		
		// Validate the link request and create Link if valid
		match crate::link::Link::validate_request(self, _data, _packet) {
			Ok(link) => {
				crate::log(&format!("[DEST] incoming_link_request: link created link_id={}", crate::hexrep(&link.link_id, false)), crate::LOG_NOTICE, false, false);
				self.links.push(link);
			}
			Err(e) => {
				crate::log(&format!("[DEST] incoming_link_request: validate_request FAILED: {}", e), crate::LOG_NOTICE, false, false);
			}
		}
		
		Ok(())
	}
	
	/// Enable ratchets for forward secrecy
	pub fn enable_ratchets(&mut self, ratchets_path: String) -> Result<(), String> {
		self.latest_ratchet_time = 0;
		self._reload_ratchets(&ratchets_path)?;
		// A fresh shared ratchet state for this destination and every clone
		// made from it from now on (router, Transport's registered copy).
		self.ratchet_generation = 0;
		self.ratchet_shared = Arc::new(Mutex::new(SharedRatchetState {
			ratchets: self.ratchets.clone(),
			latest_ratchet_time: self.latest_ratchet_time,
			generation: 0,
		}));
		Ok(())
	}
	
	/// Enforce ratchets - only accept packets encrypted with ratchet keys
	pub fn enforce_ratchets(&mut self) -> Result<(), String> {
		if self.ratchets.is_some() {
			self.enforce_ratchets = true;
			Ok(())
		} else {
			Err("Ratchets not enabled".to_string())
		}
	}
	
	/// Set the number of ratchets to retain
	pub fn set_retained_ratchets(&mut self, count: usize) -> Result<(), String> {
		if count > 0 {
			self.retained_ratchets = count;
			Ok(())
		} else {
			Err("Retained ratchets must be > 0".to_string())
		}
	}
	
	/// Set the ratchet rotation interval in seconds
	pub fn set_ratchet_interval(&mut self, interval: u64) -> Result<(), String> {
		if interval > 0 {
			self.ratchet_interval = interval;
			Ok(())
		} else {
			Err("Ratchet interval must be > 0".to_string())
		}
	}
	
	/// DEPARTURE from RNS/Destination.py (named, off by default): mirror the
	/// ratchet file. From now on every write of the ratchet file is followed
	/// by an atomic write (tmp + rename) of the identical signed bytes to
	/// `mirror_path`. A failed mirror write is logged and never fails the
	/// primary write. `None` turns the mirror off.
	///
	/// Why: the Retichat iOS app and its Notification Service Extension run
	/// separate stacks with the same identity and lxmf.delivery destination.
	/// The extension decrypts propagated messages with the app's ratchets,
	/// which it loads from a file in the App Group. The app's first announce
	/// of a run rotates a ratchet (`enable_ratchets` resets the rotation
	/// time); a copy of the file taken before that announce lacked the ratchet
	/// senders then encrypted to, and the extension could not decrypt them.
	/// The mirror makes the App Group file follow every rotation as it is
	/// persisted.
	///
	/// Set it before the first announce and on every copy of the destination
	/// that can announce (Transport's registered copy too:
	/// `Transport::set_registered_ratchets_mirror_path`).
	pub fn set_ratchets_mirror_path(&mut self, mirror_path: Option<String>) {
		self.ratchets_mirror_path = mirror_path;
	}

	/// DEPARTURE from RNS/Destination.py (named, off by default): freeze the
	/// ratchet list read-only. While frozen, `rotate_ratchets` returns
	/// `Ok(false)` without generating a ratchet and the ratchet file is never
	/// written (not even the empty file `enable_ratchets` creates when none
	/// exists). Announces still carry the newest ratchet held, and `decrypt`
	/// still reloads the file after a miss, so a ratchet another process
	/// wrote to that file is picked up.
	///
	/// Why: the Retichat iOS Notification Service Extension runs a second
	/// stack with the app's identity and reads the app's ratchets from the
	/// App Group. If it rotated (its first announce, e.g. a path response),
	/// peers would encrypt to a ratchet only the extension's copy held and the
	/// app could not decrypt their messages; if it wrote the file it would
	/// overwrite the app's mirror.
	///
	/// Freeze before `enable_ratchets` and before the destination is
	/// registered with Transport, or on every copy that can announce
	/// (`Transport::set_registered_ratchets_frozen`).
	pub fn set_ratchets_frozen(&mut self, frozen: bool) {
		self.ratchets_frozen = frozen;
	}

	/// Rotate ratchets - generates new ratchet and persists
	pub fn rotate_ratchets(&mut self) -> Result<bool, String> {
		if self.ratchets.is_some() && self.ratchets_frozen {
			// Read-only ratchets (set_ratchets_frozen): the owner of the
			// ratchet file rotates, never this copy.
			return Ok(false);
		}
		if self.ratchets.is_none() {
			return Err("Cannot rotate ratchet, ratchets are not enabled".to_string());
		}
		// One rotation at a time across every clone of this destination, and
		// always from the newest list: Python rotates its one live object;
		// here the router's copy, Transport's registered copy and the copies
		// Transport announces with its lock released (a path response, the
		// publish refresh) would otherwise each rotate from the list they
		// were cloned with, and the last to persist would drop a ratchet
		// another had already announced.
		let shared_cell = Arc::clone(&self.ratchet_shared);
		let mut shared = shared_cell.lock().unwrap_or_else(|e| e.into_inner());
		self.adopt_shared_ratchets(&shared);
		let now = SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.map(|d| d.as_secs())
			.unwrap_or(0);

		if now > self.latest_ratchet_time + self.ratchet_interval {
			// Generate a proper X25519 private key (32 random bytes)
			let mut ratchet_prv = [0u8; 32];
			use rand::RngCore;
			rand::rngs::OsRng.fill_bytes(&mut ratchet_prv);
			if let Some(ratchets) = &mut self.ratchets {
				ratchets.insert(0, ratchet_prv.to_vec());
			}
			self.latest_ratchet_time = now;
			self._clean_ratchets();
			// Persisted under the shared lock: the primary and mirror writes
			// of two clones never interleave (they share one <path>.tmp).
			let _ = self._persist_ratchets();
			shared.generation += 1;
			shared.ratchets = self.ratchets.clone();
			shared.latest_ratchet_time = now;
			self.ratchet_generation = shared.generation;
			return Ok(true);
		}
		Ok(false)
	}
	
	/// If another clone rotated since this copy last synced with the shared
	/// ratchet state, take its list (Python has one live object, so there is
	/// only ever one list). Called with the shared state locked.
	fn adopt_shared_ratchets(&mut self, shared: &SharedRatchetState) {
		if shared.generation != self.ratchet_generation && shared.ratchets.is_some() {
			self.ratchets = shared.ratchets.clone();
			self.latest_ratchet_time = shared.latest_ratchet_time;
			self.ratchet_generation = shared.generation;
		}
	}

	/// Clean up old ratchets, keeping only retained_ratchets count
	fn _clean_ratchets(&mut self) {
		if let Some(ratchets) = &mut self.ratchets {
			if ratchets.len() > self.retained_ratchets {
				ratchets.truncate(self.retained_ratchets);
			}
		}
	}
	
	/// Persist ratchets to file with signature (Python: _persist_ratchets)
	fn _persist_ratchets(&self) -> Result<(), String> {
		if self.ratchets_frozen {
			// set_ratchets_frozen: this copy never writes the ratchet file.
			return Err("Ratchets are frozen (read-only); not persisting".to_string());
		}
		let ratchets_path = self.ratchets_path.as_ref().ok_or("No ratchets path set")?;
		let ratchets = self.ratchets.as_ref().ok_or("No ratchets to persist")?;

		// The reference's file, byte for byte: umsgpack.packb(self.ratchets),
		// signed, in {"signature": bin, "ratchets": bin}.
		let packed_ratchets = pack_ratchets(ratchets)?;

		// Sign the packed ratchets with our identity
		let signature = if let Some(identity) = &self.identity {
			identity.sign(&packed_ratchets)
		} else {
			return Err("No identity for signing ratchets".to_string());
		};

		let file_data = pack_ratchet_file(&signature, &packed_ratchets)?;

		// Atomic write (tmp + rename, the reference's os.replace).
		write_ratchet_file_atomically(ratchets_path, &file_data)?;

		// set_ratchets_mirror_path: the identical signed bytes, after the
		// primary. The primary is already the truth for this process; a mirror
		// failure is reported loudly and does not undo it.
		if let Some(mirror_path) = self.ratchets_mirror_path.as_ref() {
			match write_ratchet_file_atomically(mirror_path, &file_data) {
				Ok(()) => crate::log(
					&format!("[RATCHET] mirrored {} ratchets to {}", ratchets.len(), mirror_path),
					crate::LOG_DEBUG, false, false,
				),
				Err(e) => crate::log(
					&format!("[RATCHET] MIRROR WRITE FAILED for {} -> {}: {} (the primary ratchet file was written; the mirror's reader will not have the newest ratchet)", ratchets_path, mirror_path, e),
					crate::LOG_CRITICAL, false, false,
				),
			}
		}

		Ok(())
	}
	
	/// Reload ratchets from file with signature validation (Python: _reload_ratchets)
	fn _reload_ratchets(&mut self, ratchets_path: &str) -> Result<(), String> {
		use std::path::Path;
		crate::log(&format!("[RATCHET] _reload_ratchets: path={} exists={}", ratchets_path, Path::new(ratchets_path).exists()), crate::LOG_NOTICE, false, false);
		if Path::new(ratchets_path).exists() {
			let load_attempt = |identity: &Identity| -> Result<Vec<Vec<u8>>, String> {
				let file_data = std::fs::read(ratchets_path)
					.map_err(|e| format!("Failed to read ratchet file: {}", e))?;
				let (signature, packed_ratchets) = unpack_ratchet_file(&file_data)?;
				if !identity.validate(&signature, &packed_ratchets) {
					return Err("Invalid ratchet file signature".to_string());
				}
				unpack_ratchets(&packed_ratchets)
			};

			let identity = self.identity.as_ref()
				.ok_or("No identity for ratchet validation")?;

			let result = load_attempt(identity);
			match result {
				Ok(ratchets) => {
					crate::log(&format!("[RATCHET] Loaded {} ratchets from {}", ratchets.len(), ratchets_path), crate::LOG_NOTICE, false, false);
					self.ratchets = Some(ratchets);
					self.ratchets_path = Some(ratchets_path.to_string());
				}
				Err(e) => {
					crate::log(&format!("First ratchet load attempt failed: {}. Retrying in 500ms.", e), crate::LOG_ERROR, false, false);
					std::thread::sleep(std::time::Duration::from_millis(500));
					match load_attempt(identity) {
						Ok(ratchets) => {
							crate::log("[RATCHET] Ratchet reload retry succeeded", crate::LOG_NOTICE, false, false);
							self.ratchets = Some(ratchets);
							self.ratchets_path = Some(ratchets_path.to_string());
						}
						Err(e2) => {
							crate::log(&format!("Ratchet file at {} could not be loaded: {}", ratchets_path, e2), crate::LOG_CRITICAL, false, false);
							self.ratchets = Some(Vec::new());
							self.ratchets_path = Some(ratchets_path.to_string());
						}
					}
				}
			}
		} else {
			// Initialize new ratchet file
			crate::log(&format!("[RATCHET] No existing ratchet file at {}, initialising empty", ratchets_path), crate::LOG_NOTICE, false, false);
			self.ratchets = Some(Vec::new());
			self.ratchets_path = Some(ratchets_path.to_string());
			let _ = self._persist_ratchets();
		}
		Ok(())
	}
	
	/// Create a new symmetric key for GROUP destinations
	pub fn create_keys(&mut self) -> Result<(), String> {
		match self.dest_type {
			DestinationType::Plain => Err("Plain destination cannot hold keys".to_string()),
			DestinationType::Single => Err("Single destination holds keys through Identity".to_string()),
	DestinationType::Group => {
				//  Generate 64-byte key for AES-256-CBC (32 signing + 32 encryption)
				let key_bytes: Vec<u8> = (0..64).map(|i| ((i *  13 + 7) % 256) as u8).collect();
				self.prv_bytes = Some(key_bytes.clone());
				let token = Token::new(&key_bytes)?;
				*self.token.lock().unwrap() = Some(token);
				Ok(())
			}
			DestinationType::Link => Err("Link destination manages keys internally".to_string()),
		}
	}
	
	/// Get the private key for GROUP destinations
	pub fn get_private_key(&self) -> Result<Vec<u8>, String> {
		match self.dest_type {
			DestinationType::Plain => Err("Plain destination cannot hold keys".to_string()),
			DestinationType::Single => Err("Single destination holds keys through Identity".to_string()),
			DestinationType::Group => {
				if let Some(prv_bytes) = &self.prv_bytes {
					Ok(prv_bytes.clone())
				} else {
					Err("No private key. Did you create or load one?".to_string())
				}
			}
			DestinationType::Link => Err("Link destination manages keys internally".to_string()),
		}
	}
	
	/// Load a private key for GROUP destinations
	pub fn load_private_key(&mut self, key: &[u8]) -> Result<(), String> {
		match self.dest_type {
			DestinationType::Plain => Err("Plain destination cannot hold keys".to_string()),
			DestinationType::Single => Err("Single destination holds keys through Identity".to_string()),
			DestinationType::Group => {
				if key.len() != 32 && key.len() != 64 {
					return Err("Symmetric key must be 32 or 64 bytes".to_string());
				}
				self.prv_bytes = Some(key.to_vec());
				let token = Token::new(key)?;
				*self.token.lock().unwrap() = Some(token);
				Ok(())
			}
			DestinationType::Link => Err("Link destination manages keys internally".to_string()),
		}
	}
	
	/// Load a public key (only for SINGLE destinations, handled by Identity)
	pub fn load_public_key(&self, _key: &[u8]) -> Result<(), String> {
		if self.dest_type != DestinationType::Single {
			Err("Only the 'single' destination type can hold a public key".to_string())
		} else {
			Err("A single destination holds keys through an Identity instance".to_string())
		}
	}
	
	/// Set default app_data for announces
	pub fn set_default_app_data(&mut self, app_data: Option<Vec<u8>>) {
		self.default_app_data = app_data;
	}
	
	/// Clear default app_data
	pub fn clear_default_app_data(&mut self) {
		self.default_app_data = None;
	}
	
	// Encrypt data for this destination
	pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
		match self.dest_type {
			DestinationType::Plain => Ok(plaintext.to_vec()),
			DestinationType::Single => {
				if let Some(identity) = &self.identity {
					let selected_ratchet = Identity::get_ratchet(&self.hash);
					if let Some(ref ratchet) = selected_ratchet {
						self.latest_ratchet_id = Some(Identity::ratchet_id_from_pub(ratchet));
					}
					identity.encrypt_with_ratchet(plaintext, selected_ratchet.as_deref())
				} else {
					Err("No identity for encryption".to_string())
				}
			}
			DestinationType::Group => {
				if let Ok(token_guard) = self.token.lock() {
					if let Some(token) = &*token_guard {
						token.encrypt(plaintext)
					} else {
						Err("No private key held by GROUP destination. Did you create or load one?".to_string())
					}
				} else {
					Err("Could not acquire token lock".to_string())
				}
			}
			DestinationType::Link => {
				crate::link::runtime_encrypt_for_destination(&self.hash, plaintext)
			}
		}
	}
	
	// Decrypt data for this destination
	pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
		match self.dest_type {
			DestinationType::Plain => Ok(ciphertext.to_vec()),
			DestinationType::Single => {
				// First attempt: with the newest list any clone of this
				// destination holds. Transport's registered copy and the
				// router's copy decrypt; either may have been cloned before
				// another copy's announce rotated. Until 2026-09-27 each
				// decrypted with its own list, so a packet to that rotation's
				// ratchet failed and succeeded only after the reload below.
				if self.ratchets.is_some() {
					let shared_cell = Arc::clone(&self.ratchet_shared);
					let shared = shared_cell.lock().unwrap_or_else(|e| e.into_inner());
					self.adopt_shared_ratchets(&shared);
				}
				let dest_ratchets_clone = self.ratchets.clone();
				let first_result = if let Some(identity) = self.identity.as_mut() {
					let dr = dest_ratchets_clone.as_ref().map(|r| r.as_slice());
					identity.decrypt_with_ratchets(ciphertext, dr)
				} else {
					return Err("No identity for decryption".to_string());
				};

				if first_result.is_ok() || self.ratchets.is_none() {
					return first_result;
				}

				// Ratchet mismatch: reload from disk and try again, for a file
				// ANOTHER PROCESS changed (the iOS NSE's frozen copy reads the
				// mirror the app writes; set_ratchets_frozen). Rotations in this
				// process were adopted above.
				crate::log(&format!("[RATCHET] decrypt failed with {} ratchets, reloading from disk...",
					self.ratchets.as_ref().map(|r| r.len()).unwrap_or(0)), crate::LOG_NOTICE, false, false);
				if let Some(ratchets_path) = self.ratchets_path.clone() {
					let _ = self._reload_ratchets(&ratchets_path);
				}
				let dest_ratchets_clone = self.ratchets.clone();
				crate::log(&format!("[RATCHET] after reload: {} ratchets", dest_ratchets_clone.as_ref().map(|r| r.len()).unwrap_or(0)), crate::LOG_NOTICE, false, false);
				let retry_result = if let Some(identity) = self.identity.as_mut() {
					let dr = dest_ratchets_clone.as_ref().map(|r| r.as_slice());
					identity.decrypt_with_ratchets(ciphertext, dr)
				} else {
					return Err("No identity for decryption".to_string());
				};

				// Both attempts failing means the sender used a ratchet we no
				// longer hold. As in RNS/Destination.py the packet is simply
				// undecryptable; the sender picks up our current ratchet from the
				// application's next announce. (Until 2026-09-22 this re-announced
				// on its own, once a minute at most - one more self-initiated
				// announce the reference does not have; PARITY-AUDIT-1.5.2.md B22.)
				retry_result
			}
			DestinationType::Group => {
				if let Ok(token_guard) = self.token.lock() {
					if let Some(token) = &*token_guard {
						token.decrypt(ciphertext)
					} else {
						Err("No private key held by GROUP destination. Did you create or load one?".to_string())
					}
				} else {
					Err("Could not acquire token lock".to_string())
				}
			}
			DestinationType::Link => {
				crate::link::runtime_decrypt_for_destination(&self.hash, ciphertext)
			}
		}
	}
	
	/// Sign data with this destination's identity
	pub fn sign(&self, data: &[u8]) -> Vec<u8> {
		match self.dest_type {
			DestinationType::Single => {
				if let Some(identity) = &self.identity {
					identity.sign(data)
				} else {
					Vec::new()
				}
			}
			_ => Vec::new(),
		}
	}
	
	/// Validate a signature for this destination
	pub fn validate(&self, signature: &[u8], data: &[u8]) -> bool {
		match self.dest_type {
			DestinationType::Single => {
				if let Some(identity) = &self.identity {
					identity.validate(signature, data)
				} else {
					false
				}
			}
			_ => false,
		}
	}
}

// Implement Display trait for human-readable output (__str__ equivalent)
impl std::fmt::Display for Destination {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "<{}:{}>", self.name, self.hexhash)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::identity::Identity;

	#[test]
	fn from_destination_hash_rejects_mismatched_public_key() {
		let wrong_identity = Identity::new(true);
		let wrong_public_key = wrong_identity
			.get_public_key()
			.expect("wrong identity public key");
		let dest_hash = [0x11u8; crate::reticulum::TRUNCATED_HASHLENGTH / 8];

		let _ = Identity::remember_destination(&dest_hash, &wrong_public_key, None);

		let result = Destination::from_destination_hash(&dest_hash, "lxmf", &["delivery"]);
		assert!(
			result.is_err(),
			"resolver must fail instead of forcing a mismatched hash onto the destination"
		);

		Identity::forget_destination_in_memory(&dest_hash);
	}

	#[test]
	fn from_destination_hash_accepts_swapped_public_key_order() {
		let identity = Identity::new(true);
		let destination = Destination::new_outbound(
			Some(identity.clone()),
			DestinationType::Single,
			"lxmf".to_string(),
			vec!["delivery".to_string()],
		)
		.expect("destination");

		let mut swapped_public_key = identity.get_public_key().expect("public key");
		let (left, right) = swapped_public_key.split_at_mut(32);
		left.swap_with_slice(right);

		let _ = Identity::remember_destination(&destination.hash, &swapped_public_key, None);

		let resolved = Destination::from_destination_hash(&destination.hash, "lxmf", &["delivery"])
			.expect("resolver should accept swapped key order");

		assert_eq!(resolved.hash, destination.hash);

		Identity::forget_destination_in_memory(&destination.hash);
	}

	/// The network stamp ends the announce, under its signature (RNS 1.6.2
	/// `_announce`).
	#[test]
	fn an_announce_ends_in_its_stamp_and_signs_it() {
		let _test_guard = crate::transport::tests::TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
		let identity = Identity::new(true);
		let mut destination = Destination::new_inbound(
			Some(identity.clone()),
			DestinationType::Single,
			"stamped".to_string(),
			vec!["test".to_string()],
		)
		.expect("destination");
		let app_data_after_signature = |destination: &mut Destination| {
			let packet = destination.announce(Some(b"name"), false, None, None, false).expect("announce").expect("packet");
			let key = identity.get_public_key().unwrap();
			assert!(Identity::validate_announce(&packet.data, Some(&destination.hash), Some(&key), packet.context_flag));
			packet.data[64 + 10 + 10 + 64..].to_vec()
		};
		assert_eq!(app_data_after_signature(&mut destination), b"name");

		let _stamping = crate::network_stamps::tests::StampingFor::kept_announces();
		crate::network_stamps::tests::keep_stamp(&destination.hash, [0x55; 14]);
		let expected = [&b"name"[..], &[0xC1, 0x00], &[0x55; 14], &[0x00, 0x00]].concat();
		assert_eq!(app_data_after_signature(&mut destination), expected);

		destination.stamps_announces = false;
		assert_eq!(app_data_after_signature(&mut destination), b"name");
	}

	/// A1: RNS/Destination.py:415 `receive()` never handles REQUEST — a DATA
	/// packet reaches the packet callback whatever its context, and requests
	/// exist only on links (RNS/Link.py handle_request). Until 2026-09-22 a
	/// REQUEST-context packet was intercepted here and dispatched at the
	/// destination with the hex of the path hash as the path, no remote
	/// identity and no allow check.
	#[test]
	fn a_request_context_data_packet_reaches_the_packet_callback() {
		let mut destination = Destination::new_inbound(
			None,
			DestinationType::Plain,
			"test".to_string(),
			vec!["a1".to_string()],
		)
		.expect("plain inbound destination");

		let handled = Arc::new(Mutex::new(0usize));
		let handled_cb = Arc::clone(&handled);
		destination
			.register_request_handler(
				"/a1".to_string(),
				Some(Arc::new(
					move |_p: &str,
					      _d: &[u8],
					      _r: &[u8],
					      _i: Option<&Identity>,
					      _l: Option<&crate::link::LinkHandle>,
					      _t: f64| {
						*handled_cb.lock().unwrap() += 1;
						Vec::new()
					},
				)),
				ALLOW_ALL,
				None,
				false,
			)
			.expect("request handler");

		let seen = Arc::new(Mutex::new(None::<Vec<u8>>));
		let seen_cb = Arc::clone(&seen);
		destination.callbacks.packet = Some(Arc::new(move |data: &[u8], _p: &Packet| {
			*seen_cb.lock().unwrap() = Some(data.to_vec());
		}));

		// The wire form of a request: [timestamp, path_hash, data]. If this
		// were dispatched as a request, the handler above would run.
		let mut plaintext = Vec::new();
		rmpv::encode::write_value(
			&mut plaintext,
			&rmpv::Value::Array(vec![
				rmpv::Value::F64(0.0),
				rmpv::Value::Binary(crate::identity::truncated_hash(b"/a1")),
				rmpv::Value::Nil,
			]),
		)
		.unwrap();

		let mut packet = Packet::new(
			Some(destination.clone()),
			plaintext.clone(),
			DATA,
			crate::packet::REQUEST,
			crate::transport::BROADCAST,
			crate::packet::HEADER_1,
			None,
			None,
			false,
			0,
		);
		packet.data = plaintext.clone();

		assert!(destination.receive(&packet).expect("receive"), "a DATA packet is handled");

		let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
		while seen.lock().unwrap().is_none() && std::time::Instant::now() < deadline {
			std::thread::sleep(std::time::Duration::from_millis(10));
		}
		assert_eq!(
			seen.lock().unwrap().as_deref(),
			Some(&plaintext[..]),
			"a REQUEST-context DATA packet must reach the packet callback, as in Python"
		);
		assert_eq!(
			*handled.lock().unwrap(),
			0,
			"a destination must never dispatch a request; requests exist only on links"
		);
	}

	/// A16: RNS/Destination.py:160 — an IN destination of any type but PLAIN
	/// created without an identity mints one, and its hexhash becomes the
	/// last aspect. An OUT destination without an identity is still an error.
	#[test]
	fn inbound_destination_without_an_identity_mints_one_and_appends_its_hexhash() {
		let destination = Destination::new_inbound(
			None,
			DestinationType::Single,
			"test".to_string(),
			vec!["a16".to_string()],
		)
		.expect("an inbound SINGLE destination mints its own identity");

		let identity_hash = destination
			.identity
			.as_ref()
			.expect("an identity was minted")
			.hash
			.as_ref()
			.expect("identity hash")
			.clone();
		let hexhash = crate::hexrep(&identity_hash, false);

		assert_eq!(
			destination.aspects,
			vec!["a16".to_string(), hexhash.clone()],
			"the minted identity's hexhash is appended as the last aspect"
		);
		assert_eq!(
			destination.hash,
			Destination::hash(Some(&identity_hash), "test", &["a16", hexhash.as_str()]),
			"the appended aspect is part of the destination hash"
		);

		assert!(
			Destination::new_outbound(
				None,
				DestinationType::Single,
				"test".to_string(),
				vec!["a16".to_string()],
			)
			.is_err(),
			"an outbound SINGLE destination still cannot be created without an identity"
		);
	}

	// --- Ratchet mirror and frozen ratchets (A29; Retichat iOS app + NSE) ---

	/// A fresh directory under the system temp dir, removed on drop.
	struct TempDir(std::path::PathBuf);
	impl TempDir {
		fn new(tag: &str) -> Self {
			let dir = std::env::temp_dir().join(format!(
				"rns_ratchet_{}_{}",
				tag,
				crate::hexrep(&crate::identity::get_random_hash(), false)
			));
			std::fs::create_dir_all(&dir).expect("temp dir");
			TempDir(dir)
		}
		fn file(&self, name: &str) -> String {
			self.0.join(name).to_string_lossy().to_string()
		}
	}
	impl Drop for TempDir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	fn delivery_destination(identity: &Identity) -> Destination {
		Destination::new_inbound(
			Some(identity.clone()),
			DestinationType::Single,
			"ratchettest".to_string(),
			vec!["delivery".to_string()],
		)
		.expect("inbound destination")
	}

	fn ratchet_pub(prv: &[u8]) -> Vec<u8> {
		Identity::ratchet_public_bytes(prv).expect("ratchet public bytes")
	}

	fn contains(haystack: &[u8], needle: &[u8]) -> bool {
		haystack.windows(needle.len()).any(|w| w == needle)
	}

	/// Build (never send) an announce and return its announce data.
	fn announce_data(destination: &mut Destination) -> Vec<u8> {
		destination
			.announce(None, false, None, None, false)
			.expect("announce")
			.expect("an unsent announce packet")
			.data
	}

	#[test]
	fn the_ratchet_mirror_receives_the_identical_signed_file_on_every_rotation() {
		let dir = TempDir::new("mirror");
		let primary = dir.file("app.ratchets");
		let mirror = dir.file("nse.ratchets");
		let identity = Identity::new(true);

		let mut app = delivery_destination(&identity);
		app.set_ratchets_mirror_path(Some(mirror.clone()));
		app.enable_ratchets(primary.clone()).expect("enable_ratchets");
		assert_eq!(
			std::fs::read(&mirror).expect("the empty ratchet file enable_ratchets creates is mirrored"),
			std::fs::read(&primary).expect("primary"),
		);

		// The first announce of a run rotates (enable_ratchets resets the
		// rotation time): exactly the rotation the NSE's copy used to miss.
		let data = announce_data(&mut app);
		let newest = app.ratchets.as_ref().expect("ratchets")[0].clone();
		assert!(contains(&data, &ratchet_pub(&newest)), "the announce carries the new ratchet");
		assert_eq!(
			std::fs::read(&mirror).expect("mirror"),
			std::fs::read(&primary).expect("primary"),
			"the mirror holds byte for byte the signed file the primary holds"
		);

		// A second rotation is mirrored too.
		app.latest_ratchet_time = 0;
		assert!(app.rotate_ratchets().expect("rotate"));
		assert_eq!(std::fs::read(&mirror).unwrap(), std::fs::read(&primary).unwrap());

		// The mirror is a valid ratchet file for the same identity: a second
		// copy of the destination loads both ratchets from it.
		let mut reader = delivery_destination(&identity);
		reader.set_ratchets_frozen(true);
		reader.enable_ratchets(mirror.clone()).expect("enable_ratchets on the mirror");
		assert_eq!(reader.ratchets, app.ratchets, "the mirror loads the app's ratchets, newest first");
		assert!(!std::path::Path::new(&format!("{}.tmp", mirror)).exists(), "no temporary file is left behind");
	}

	#[test]
	fn a_failed_mirror_write_never_fails_the_primary() {
		let dir = TempDir::new("mirrorfail");
		let primary = dir.file("app.ratchets");
		let unwritable = dir.file("no_such_directory/nse.ratchets");
		let identity = Identity::new(true);

		let mut app = delivery_destination(&identity);
		app.set_ratchets_mirror_path(Some(unwritable.clone()));
		app.enable_ratchets(primary.clone()).expect("enable_ratchets succeeds although the mirror cannot be written");
		assert!(app.rotate_ratchets().expect("rotation succeeds although the mirror cannot be written"));
		assert!(!std::path::Path::new(&unwritable).exists());

		let mut reloaded = delivery_destination(&identity);
		reloaded.enable_ratchets(primary.clone()).expect("reload the primary");
		assert_eq!(reloaded.ratchets, app.ratchets, "the primary holds the rotated ratchet");
		assert_eq!(reloaded.ratchets.as_ref().map(|r| r.len()), Some(1));
	}

	#[test]
	fn frozen_ratchets_never_rotate_or_write_and_announces_carry_the_existing_ratchet() {
		let dir = TempDir::new("frozen");
		let path = dir.file("shared.ratchets");
		let identity = Identity::new(true);

		// The owner (the app) writes one ratchet.
		let mut owner = delivery_destination(&identity);
		owner.enable_ratchets(path.clone()).expect("enable_ratchets");
		assert!(owner.rotate_ratchets().expect("rotate"));
		let owned = owner.ratchets.clone().expect("ratchets");
		let before = std::fs::read(&path).expect("ratchet file");

		// The frozen copy (the NSE) loads it and announces: enable_ratchets
		// reset its rotation time, so an unfrozen copy would rotate here.
		let mut frozen = delivery_destination(&identity);
		frozen.set_ratchets_frozen(true);
		frozen.enable_ratchets(path.clone()).expect("enable_ratchets");
		let data = announce_data(&mut frozen);
		assert!(contains(&data, &ratchet_pub(&owned[0])), "the announce carries the existing newest ratchet");
		assert_eq!(frozen.ratchets.as_ref(), Some(&owned), "no ratchet was generated");
		assert_eq!(frozen.rotate_ratchets(), Ok(false), "a frozen destination never rotates");
		assert_eq!(std::fs::read(&path).expect("ratchet file"), before, "the ratchet file is untouched");
		assert!(!std::path::Path::new(&format!("{}.tmp", path)).exists(), "not even a temporary file was written");

		// Frozen before enable_ratchets, a missing file is not created.
		let missing = dir.file("missing.ratchets");
		let mut frozen_empty = delivery_destination(&identity);
		frozen_empty.set_ratchets_frozen(true);
		frozen_empty.enable_ratchets(missing.clone()).expect("enable_ratchets");
		let _ = announce_data(&mut frozen_empty);
		assert!(!std::path::Path::new(&missing).exists(), "a frozen destination never creates the ratchet file");
		assert_eq!(frozen_empty.ratchets.as_ref().map(|r| r.len()), Some(0));
	}

	#[test]
	fn a_frozen_destination_reloads_a_ratchet_the_owner_mirrored_after_it_loaded() {
		let dir = TempDir::new("reload");
		let primary = dir.file("app.ratchets");
		let mirror = dir.file("nse.ratchets");
		let identity = Identity::new(true);

		let mut app = delivery_destination(&identity);
		app.set_ratchets_mirror_path(Some(mirror.clone()));
		app.enable_ratchets(primary.clone()).expect("enable_ratchets");
		assert!(app.rotate_ratchets().expect("first rotation"));

		// The NSE starts with the one ratchet the mirror holds.
		let mut nse = delivery_destination(&identity);
		nse.set_ratchets_frozen(true);
		nse.enable_ratchets(mirror.clone()).expect("enable_ratchets");
		assert_eq!(nse.ratchets.as_ref().map(|r| r.len()), Some(1));

		// While it runs, the app rotates; the rotation reaches the mirror.
		app.latest_ratchet_time = 0;
		assert!(app.rotate_ratchets().expect("second rotation"));
		let newest = app.ratchets.as_ref().expect("ratchets")[0].clone();

		// A sender encrypts to the newest ratchet (the app's announce).
		let plaintext = b"propagated to the newest ratchet".to_vec();
		let ciphertext = identity
			.encrypt_with_ratchet(&plaintext, Some(&ratchet_pub(&newest)))
			.expect("encrypt");

		let mirror_before = std::fs::read(&mirror).expect("mirror");
		assert_eq!(
			nse.decrypt(&ciphertext).expect("the frozen copy reloads the mirror after a miss and decrypts"),
			plaintext
		);
		assert_eq!(nse.ratchets, app.ratchets, "the reload picked up the app's rotation");
		assert_eq!(std::fs::read(&mirror).expect("mirror"), mirror_before, "the reload wrote nothing");
	}

	/// Clones of one destination (the router's, Transport's registered copy,
	/// the copies Transport announces with its lock released) share their
	/// ratchet state: a clone that is due to rotate after another clone
	/// already rotated adopts that rotation instead of rotating again from
	/// its stale list, so the ratchet the first clone announced stays in the
	/// list and in the file (primary and mirror).
	#[test]
	fn a_clone_due_to_rotate_adopts_a_rotation_another_clone_made() {
		let dir = TempDir::new("clones");
		let primary = dir.file("app.ratchets");
		let mirror = dir.file("nse.ratchets");
		let identity = Identity::new(true);

		let mut original = delivery_destination(&identity);
		original.set_ratchets_mirror_path(Some(mirror.clone()));
		original.enable_ratchets(primary.clone()).expect("enable_ratchets");
		// Both clones taken before any rotation, both due (enable_ratchets
		// reset the rotation time): the publish refresh and a path response.
		let mut sweep = original.clone();
		let mut path_response = original.clone();

		let sweep_data = announce_data(&mut sweep);
		let announced = sweep.ratchets.as_ref().expect("ratchets")[0].clone();
		assert!(contains(&sweep_data, &ratchet_pub(&announced)));

		let pr_data = announce_data(&mut path_response);
		assert_eq!(path_response.ratchets, sweep.ratchets, "the second clone adopted the first clone's rotation");
		assert!(contains(&pr_data, &ratchet_pub(&announced)), "and announces the same ratchet");
		assert_eq!(path_response.rotate_ratchets(), Ok(false), "and is not due again");

		let mut reader = delivery_destination(&identity);
		reader.set_ratchets_frozen(true);
		reader.enable_ratchets(primary.clone()).expect("load the primary");
		assert_eq!(reader.ratchets, sweep.ratchets, "the file holds the announced ratchet");
		assert_eq!(std::fs::read(&mirror).unwrap(), std::fs::read(&primary).unwrap());

		// The original (the router's copy) adopts it too on its next rotation.
		assert_eq!(original.rotate_ratchets(), Ok(false));
		assert_eq!(original.ratchets, sweep.ratchets);
	}

	/// Clones rotating on different threads at the same moment make exactly
	/// one rotation, and every clone ends with it: no announced ratchet is
	/// lost and the file writes (one shared <path>.tmp) never interleave.
	#[test]
	fn clones_rotating_at_once_make_one_rotation() {
		let dir = TempDir::new("threads");
		let primary = dir.file("app.ratchets");
		let mirror = dir.file("nse.ratchets");
		let identity = Identity::new(true);

		let mut original = delivery_destination(&identity);
		original.set_ratchets_mirror_path(Some(mirror.clone()));
		original.enable_ratchets(primary.clone()).expect("enable_ratchets");

		let copies = 8;
		let barrier = Arc::new(std::sync::Barrier::new(copies));
		let handles: Vec<_> = (0..copies)
			.map(|_| {
				let mut copy = original.clone();
				let barrier = barrier.clone();
				thread::spawn(move || {
					barrier.wait();
					let rotated = copy.rotate_ratchets().expect("rotate");
					(rotated, copy.ratchets.clone())
				})
			})
			.collect();
		let results: Vec<_> = handles.into_iter().map(|h| h.join().expect("thread")).collect();
		assert_eq!(results.iter().filter(|(rotated, _)| *rotated).count(), 1, "exactly one clone rotated");
		let lists: Vec<_> = results.into_iter().map(|(_, list)| list).collect();
		assert!(lists.iter().all(|l| l == &lists[0]), "every clone holds the one rotation");
		assert_eq!(lists[0].as_ref().map(|l| l.len()), Some(1));

		let mut reader = delivery_destination(&identity);
		reader.set_ratchets_frozen(true);
		reader.enable_ratchets(mirror.clone()).expect("load the mirror");
		assert_eq!(reader.ratchets, lists[0], "the mirror holds the one rotation");
		assert_eq!(std::fs::read(&mirror).unwrap(), std::fs::read(&primary).unwrap());
	}

	/// A clone taken before another clone rotated (Transport's registered
	/// copy, registered before the app copy's first announce) decrypts a
	/// packet to that rotation's ratchet from the shared state, with no
	/// reload from disk. The file is removed first, so a reload could not
	/// supply the ratchet: before 2026-09-27 the registered copy decrypted
	/// with its own stale list, failed, reloaded, and failed here.
	#[test]
	fn a_clone_decrypts_with_a_ratchet_another_clone_rotated_without_a_reload() {
		let dir = TempDir::new("decrypt_shared");
		let primary = dir.file("app.ratchets");
		let identity = Identity::new(true);

		let mut app = delivery_destination(&identity);
		app.enable_ratchets(primary.clone()).expect("enable_ratchets");
		let mut registered = app.clone();
		let mut router = app.clone();
		assert_eq!(registered.ratchets.as_ref().map(|r| r.len()), Some(0));

		let _ = announce_data(&mut app); // rotates on the app copy only
		let newest = app.ratchets.as_ref().expect("ratchets")[0].clone();
		std::fs::remove_file(&primary).expect("remove the ratchet file");

		let plaintext = b"to the ratchet the app copy announced".to_vec();
		let ciphertext = identity.encrypt_with_ratchet(&plaintext, Some(&ratchet_pub(&newest))).expect("encrypt");
		assert_eq!(registered.decrypt(&ciphertext).expect("the registered copy decrypts from the shared state"), plaintext);
		assert_eq!(registered.ratchets, app.ratchets, "and now holds the shared list");
		assert_eq!(router.decrypt(&ciphertext).expect("so does every other clone"), plaintext);
		assert!(!std::path::Path::new(&primary).exists(), "no reload from disk happened (a reload of a missing file writes a new one)");

		// A second rotation, again on another clone, reaches the others too.
		registered.latest_ratchet_time = 0;
		assert!(registered.rotate_ratchets().expect("rotate"));
		let second = registered.ratchets.as_ref().expect("ratchets")[0].clone();
		let ciphertext = identity.encrypt_with_ratchet(&plaintext, Some(&ratchet_pub(&second))).expect("encrypt");
		std::fs::remove_file(&primary).expect("remove the ratchet file again");
		assert_eq!(app.decrypt(&ciphertext).expect("the app copy decrypts the second rotation's ratchet"), plaintext);
		assert_eq!(app.ratchets.as_ref().map(|r| r.len()), Some(2), "both ratchets held");
		assert!(!std::path::Path::new(&primary).exists());
	}

	/// The ratchet list's signed data is what the reference's
	/// `umsgpack.packb(self.ratchets)` writes: an array of bin. Until
	/// 2026-09-27 each ratchet was an array of integers.
	#[test]
	fn the_ratchet_file_holds_each_ratchet_as_bin() {
		let dir = TempDir::new("bin");
		let path = dir.file("app.ratchets");
		let identity = Identity::new(true);
		let mut app = delivery_destination(&identity);
		app.enable_ratchets(path.clone()).expect("enable_ratchets");
		assert!(app.rotate_ratchets().expect("rotate"));
		app.latest_ratchet_time = 0;
		assert!(app.rotate_ratchets().expect("rotate"));
		let held = app.ratchets.clone().expect("ratchets");

		let data = std::fs::read(&path).expect("ratchet file");
		let outer = rmpv::decode::read_value(&mut &data[..]).expect("msgpack");
		let keys: Vec<&str> = outer.as_map().expect("a map").iter().map(|(k, _)| k.as_str().expect("str key")).collect();
		assert_eq!(keys, vec!["signature", "ratchets"], "the reference's key order");
		let (signature, packed) = unpack_ratchet_file(&data).expect("fields");
		assert!(identity.validate(&signature, &packed), "signed by the identity");
		let inner = rmpv::decode::read_value(&mut &packed[..]).expect("inner msgpack");
		let items = inner.as_array().expect("an array");
		assert_eq!(items.len(), 2);
		for (item, ratchet) in items.iter().zip(held.iter()) {
			assert_eq!(item, &rmpv::Value::Binary(ratchet.clone()), "each ratchet is bin, newest first");
		}

		// Round trip.
		let mut reader = delivery_destination(&identity);
		reader.set_ratchets_frozen(true);
		reader.enable_ratchets(path.clone()).expect("reload");
		assert_eq!(reader.ratchets, Some(held));
	}

	/// Ratchet files this stack wrote before 2026-09-27 (each ratchet an
	/// array of integers, keys in any order) still load, and the next
	/// rotation rewrites the file as bin.
	#[test]
	fn a_legacy_int_array_ratchet_file_still_loads() {
		let dir = TempDir::new("legacy");
		let path = dir.file("app.ratchets");
		let identity = Identity::new(true);
		let legacy: Vec<Vec<u8>> = vec![(0u8..32).collect(), (200u8..232).collect()];
		// What `rmp_serde::to_vec(&Vec<Vec<u8>>)` and the HashMap of ByteBuf wrote.
		let packed = rmp_serde::to_vec(&legacy).expect("legacy pack");
		assert_eq!(packed[1], 0xdc, "a sanity check: the legacy form is an array (array16 of ints), not bin");
		let signature = identity.sign(&packed);
		let outer: HashMap<String, serde_bytes::ByteBuf> = [
			("ratchets".to_string(), serde_bytes::ByteBuf::from(packed.clone())),
			("signature".to_string(), serde_bytes::ByteBuf::from(signature)),
		]
		.into_iter()
		.collect();
		std::fs::write(&path, rmp_serde::to_vec(&outer).expect("legacy outer")).expect("write legacy file");

		let mut app = delivery_destination(&identity);
		app.enable_ratchets(path.clone()).expect("enable_ratchets");
		assert_eq!(app.ratchets.as_ref(), Some(&legacy), "the legacy file loads");

		assert!(app.rotate_ratchets().expect("rotate"));
		let data = std::fs::read(&path).expect("ratchet file");
		let (_, packed) = unpack_ratchet_file(&data).expect("fields");
		let inner = rmpv::decode::read_value(&mut &packed[..]).expect("inner");
		assert!(inner.as_array().expect("array").iter().all(|v| matches!(v, rmpv::Value::Binary(_))), "rewritten as bin");
		assert_eq!(&app.ratchets.as_ref().expect("ratchets")[1..], &legacy[..], "the legacy ratchets are kept");
	}

	/// The Python reference (the workspace .venv, rns 1.5.2) loads a ratchet
	/// file this stack wrote, with its own `_reload_ratchets`, and gets the
	/// same ratchet keys; the file it writes for the same identity and
	/// ratchets is byte for byte this stack's (Ed25519 signatures are
	/// deterministic). The iOS mirror is the same bytes, so it holds too.
	#[test]
	fn the_python_reference_loads_a_rust_ratchet_file() {
		let python = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.venv/bin/python");
		assert!(python.exists(), "the Python reference is needed: {} (see AGENTS.md, Key environment)", python.display());
		let dir = TempDir::new("python");
		let path = dir.file("app.ratchets");
		let mirror = dir.file("nse.ratchets");
		let python_path = dir.file("python.ratchets");
		let identity = Identity::new(true);
		let mut app = delivery_destination(&identity);
		app.set_ratchets_mirror_path(Some(mirror.clone()));
		app.enable_ratchets(path.clone()).expect("enable_ratchets");
		for _ in 0..3 {
			app.latest_ratchet_time = 0;
			assert!(app.rotate_ratchets().expect("rotate"));
		}
		let pubs: Vec<String> = app.ratchets.as_ref().expect("ratchets").iter().map(|r| crate::hexrep(&ratchet_pub(r), false)).collect();

		let script = r#"
import sys, threading, RNS
identity = RNS.Identity.from_bytes(bytes.fromhex(sys.argv[1]))
d = object.__new__(RNS.Destination)
d.type = RNS.Destination.SINGLE
d.identity = identity
d.ratchet_file_lock = threading.Lock()
d.ratchets = None
d._reload_ratchets(sys.argv[2])
for r in d.ratchets:
    if not isinstance(r, bytes) or len(r) != 32:
        sys.exit("not a ratchet key: %r" % (r,))
d.ratchets_path = sys.argv[3]
d._persist_ratchets()
print(",".join(RNS.Identity._ratchet_public_bytes(r).hex() for r in d.ratchets))
"#;
		for file in [&path, &mirror] {
			let out = std::process::Command::new(&python)
				.arg("-c")
				.arg(script)
				.arg(crate::hexrep(&identity.get_private_key().expect("private key"), false))
				.arg(file)
				.arg(&python_path)
				.output()
				.expect("run the Python reference");
			assert!(
				out.status.success(),
				"the Python reference could not load {}: {}",
				file,
				String::from_utf8_lossy(&out.stderr)
			);
			assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), pubs.join(","), "Python loads the same ratchets, newest first");
			assert_eq!(
				std::fs::read(&python_path).expect("the file Python wrote"),
				std::fs::read(&path).expect("the file Rust wrote"),
				"Python writes the same file byte for byte"
			);
		}
	}
}
