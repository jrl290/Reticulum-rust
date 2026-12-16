//! Interop harness for how often RNS 1.6 nodes take an announce: the Rust end.
//!
//! `tests/interop/announce_limit.py` (through `tests/interop/announce_limit_run.sh`)
//! runs this as an app on a phone. It publishes one address every 65 minutes,
//! and its folder keeps the identity, the announce stamp and the stack's files
//! from one run to the next.
//!
//!   announce_limit <config_dir>
//!
//! Prints `@@DEST <hash>` once the address is published and has its announce
//! stamp. Commands on stdin, one per line:
//!
//!   NUDGE   the platform says the network is back
//!   QUIT

use std::io::BufRead;
use std::path::PathBuf;
use std::time::Duration;

use reticulum_rust::destination::{Destination, DestinationType};
use reticulum_rust::identity::Identity;
use reticulum_rust::interfaces::tcp_interface::nudge_reconnect;
use reticulum_rust::network_stamps::{after_announce_stamp, set_stamping, Stamping};
use reticulum_rust::reticulum::Reticulum;
use reticulum_rust::transport::Transport;

fn main() {
    let folder = PathBuf::from(std::env::args().nth(1).expect("usage: announce_limit <config_dir>"));
    let kept = folder.join("identity");
    if !kept.exists() {
        Identity::new(true).to_file(&kept).expect("keep the identity");
    }
    set_stamping(Stamping::All);
    Reticulum::init(Some(folder), None, None, None, false, None).expect("Reticulum init");

    let identity = Identity::from_file(&kept).expect("the identity");
    let public_key = identity.get_public_key().expect("its public key");
    let destination =
        Destination::new_inbound(Some(identity), DestinationType::Single, "interop".to_string(), vec!["limit".to_string()])
            .expect("create destination");
    let (hash, name_hash) = (destination.hash.clone(), destination.name_hash.clone());
    Transport::register_destination(destination);
    Transport::publish_destination(hash.clone(), Some(Duration::from_secs(65 * 60)), Some(b"rust".to_vec()));
    let said = reticulum_rust::hexrep(&hash, false);
    after_announce_stamp(&hash, &public_key, &name_hash, move || println!("@@DEST {said}"));

    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        match line.as_str() {
            "NUDGE" => nudge_reconnect(),
            "QUIT" => break,
            _ => println!("@@ERROR unknown command: {line}"),
        }
    }
    std::process::exit(0);
}
