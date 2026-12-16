//! Interop harness for the network stamps of Reticulum 1.6: the Rust end.
//!
//! `tests/interop/stamps_interop.py` (through `tests/interop/stamps_run.sh`)
//! drives this binary and stock Python peers through a stock transport node
//! over loopback TCP. See that script for what it checks.
//!
//!   stamps_interop <config_dir> <all | off>
//!
//! The process publishes one IN SINGLE destination `interop.stamps` with the
//! app data `rust`, and hears the announces of `interop.stamps_py`.
//!
//! Commands on stdin, one per line; every reply is a line starting `@@`
//! (everything else on stdout is the stack's log):
//!
//!   KEEP <hash> <public key> <name hash>   make that address's announce stamp
//!                          -> @@KEPT <hash>, once it is in <config_dir>/storage/stamps
//!   PATH <hash>            ask for a path      -> @@PATH <hash> | @@NOPATH <hash>
//!   LINK <hash> <text>     send the text on a new link
//!                          -> @@PROVEN <text> ms=<n> | @@REFUSED <text>
//!   QUIT
//!
//! Unprompted: `@@DEST <hash>` once published, `@@HEARD <hash> app_data=<hex>
//! link_cost=<n|none>` for each announce, `@@RX <text>` for each packet on a
//! link to this process.

use std::io::BufRead;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reticulum_rust::destination::{Destination, DestinationType};
use reticulum_rust::identity::Identity;
use reticulum_rust::link::{Link, LinkHandle, MODE_AES256_CBC};
use reticulum_rust::network_stamps::{after_announce_stamp, set_stamping, Stamping};
use reticulum_rust::reticulum::Reticulum;
use reticulum_rust::transport::{AnnounceHandler, Transport};

const APP_NAME: &str = "interop";
const ASPECT: &str = "stamps";
const PEER_ASPECT: &str = "stamps_py";

fn hex(b: &[u8]) -> String {
    reticulum_rust::hexrep(b, false)
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
}

fn say(line: String) {
    println!("@@{line}");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let stamping = match args.get(2).map(String::as_str) {
        Some("all") => Stamping::All,
        Some("off") => Stamping::Off,
        _ => {
            eprintln!("usage: stamps_interop <config_dir> <all | off>");
            std::process::exit(2);
        }
    };
    set_stamping(stamping);
    Reticulum::init(Some(PathBuf::from(&args[1])), None, None, None, false, None).expect("Reticulum init");

    Transport::register_announce_handler(AnnounceHandler {
        aspect_filter: Some(format!("{APP_NAME}.{PEER_ASPECT}")),
        receive_path_responses: true,
        callback: Arc::new(|hash: &[u8], _identity, app_data, _packet_hash, _is_path_response| {
            let cost = Identity::recall_link_cost(hash).map_or("none".to_string(), |c| c.to_string());
            say(format!("HEARD {} app_data={} link_cost={cost}", hex(hash), hex(app_data)));
        }),
    });

    let mut destination =
        Destination::new_inbound(Some(Identity::new(true)), DestinationType::Single, APP_NAME.to_string(), vec![ASPECT.to_string()])
            .expect("create destination");
    destination.set_link_established_callback(Some(Arc::new(|link: LinkHandle| {
        link.set_packet_callback(Some(Arc::new(|text: &[u8], _packet| say(format!("RX {}", String::from_utf8_lossy(text))))));
    })));
    let hash = destination.hash.clone();
    Transport::register_destination(destination);
    Transport::publish_destination(hash.clone(), Some(Duration::from_secs(1800)), Some(b"rust".to_vec()));
    say(format!("DEST {}", hex(&hash)));

    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        match line.split_whitespace().collect::<Vec<_>>().as_slice() {
            ["KEEP", hash, public_key, name_hash] => {
                let kept = hash.to_string();
                after_announce_stamp(&bytes(hash), &bytes(public_key), &bytes(name_hash), move || say(format!("KEPT {kept}")));
            }
            ["PATH", hash] => {
                let found = Transport::await_path(&bytes(hash), Some(5.0), None);
                say(format!("{} {hash}", if found { "PATH" } else { "NOPATH" }));
            }
            ["LINK", hash, text] => link(&bytes(hash), text.to_string()),
            ["QUIT"] => break,
            _ => say(format!("ERROR unknown command: {line}")),
        }
    }
    std::process::exit(0);
}

/// Opens a link, sends `text` on it and reports its proof, or that the link
/// closed without one.
fn link(hash: &[u8], text: String) {
    let destination = Destination::from_destination_hash(hash, APP_NAME, &[PEER_ASPECT]).expect("the address is known");
    let link = LinkHandle::spawn(Link::new_outbound(destination, MODE_AES256_CBC).expect("create link"));
    let started = Instant::now();
    let proven = Arc::new(AtomicBool::new(false));
    let (text_up, proven_up) = (text.clone(), proven.clone());
    link.set_link_established_callback(Some(Arc::new(move |link: LinkHandle| {
        let (text, proven) = (text_up.clone(), proven_up.clone());
        let receipt = link.send_packet_with_receipt(text.as_bytes()).expect("send").expect("a receipt");
        receipt.set_delivery_callback(Arc::new(move |_| {
            proven.store(true, Ordering::SeqCst);
            say(format!("PROVEN {text} ms={}", started.elapsed().as_millis()));
        }));
    })));
    link.set_link_closed_callback(Some(Arc::new(move |_| {
        if !proven.load(Ordering::SeqCst) {
            say(format!("REFUSED {text}"));
        }
    })));
    if link.initiate().is_err() {
        say("ERROR no link request was sent".to_string());
    }
}
