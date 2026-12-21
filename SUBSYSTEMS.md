# Reticulum-rust application-facing subsystems

This document catalogues the high-level, declarative subsystems that
Reticulum-rust exposes to applications. They exist to separate **what
the app wants** ("I want a connection to this destination", "I want
this destination to be reachable") from **how the system provides it**
(path discovery, link establishment, retry strategy, interface
liveness, announce scheduling, NAT/iface flap recovery).

The principle every subsystem in this document shares:

> Apps express durable intent declaratively. The runtime owns the
> mechanics — including retry, refresh, and recovery — and exposes
> three states: **trying (yellow)**, **ready (green)**, **failed and
> waiting (red)**.

If you find yourself writing app-level retry, polling, or "wait
N seconds and try again" logic, the subsystem is doing the wrong
thing — fix the subsystem, do not paper over it in the app.
(See `DESIGN_PRINCIPLES.md` §1–§7.)

---

## 1. AppLinks — declarative durable connections

**Source:** `src/app_links.rs`
**FFI:** `app_link_open`, `app_link_close`, `app_link_status`,
`app_link_send`, `app_link_set_inbound_callback`, `app_link_network_changed`

### What the app expresses

- "I want a link held open to destination `X`."
  (`AppLinks::open(dest)`)
- "I want to send this packet through the link to `X`."
  (`AppLinks::send(dest, payload)`)
- "Call me when a packet arrives on the link to `X`."
  (`AppLinks::set_inbound_callback(dest, cb)`)
- "I no longer need a link to `X`."
  (`AppLinks::close(dest)`)
- "The host network state just changed (cell→wifi, foregrounded,
  backgrounded, etc.) — re-evaluate everything."
  (`AppLinks::network_changed()`)

### What the system owns

- **Path discovery.** If we have no path, emit a `PATH_REQUEST`. Race
  the cached-path attempt and the path-request attempt in parallel
  (path racing), use whichever produces a working link first, tear
  down the loser.
- **Link establishment.** Open a Reticulum `LINK` over the chosen
  path; track its `STATE_PENDING` → `STATE_ACTIVE` transitions.
- **Liveness.** While `STATE_ACTIVE`, the system maintains the link
  via the link-keepalive mechanism. If the link goes inactive or
  closes, the AppLink moves back to *trying* or *failed*.
- **Retry policy.**
  - Try once on cold open.
  - On a successful open that later fails, **one** automatic re-open
    attempt.
  - After that: **no further automatic retries**. State goes to
    *failed* and stays there until a re-trigger event.
- **Re-trigger events** (move from *failed* back to *trying*):
  - An interface transitions `online: false → true`
    (network change, app foregrounded, NAT rebinding, TCP reconnect).
  - An announce arrives for the target destination.
  - The host calls `AppLinks::network_changed()` explicitly.
  - The host calls `AppLinks::open()` again on the same destination
    (idempotent re-arm).
- **Interface gating.** All establishment attempts are only initiated
  on interfaces whose `online == true`. AppLinks does not hold a
  `STATE_PENDING` link request against a dead interface.
- **Sending a message.** `AppLinks::send` goes through a fixed order of
  steps, once: an open link, the path that is known, a path request on the
  fast connections, then one on the radios. The app-links repository has them
  in its README and in `src/send.rs`.

### Public state surface (the "three lights")

| Color  | Meaning                                              |
|--------|------------------------------------------------------|
| Yellow | Trying — path requested, link establishing, racer in flight |
| Green  | Open and ready — link is `STATE_ACTIVE`              |
| Red    | Tries failed; waiting for a re-trigger event         |

> Never show Green until the link is genuinely active.
> Never show Red for "not yet attempted" — that is Grey
> (handled at the UI layer; AppLinks does not emit Grey).

### What the app must NOT do

- Do not poll path tables.
- Do not call `Transport::request_path` itself.
- Do not start, retry, or tear down `Link` instances directly.
- Do not implement timeouts. The runtime owns ordering and readiness.
- Do not call `app_link_open` in a tight loop. Once is enough; the
  runtime keeps trying until the link is up or fails terminally.

### Reference contract

```rust
// App startup, once per durable peer:
AppLinks::open(peer_dest_hash);
AppLinks::set_inbound_callback(peer_dest_hash, |bytes| { ... });

// On user action:
AppLinks::send(peer_dest_hash, payload);

// On host platform network event (Wi-Fi join, app foregrounded, etc):
AppLinks::network_changed();

// At app shutdown / "I don't want this peer anymore":
AppLinks::close(peer_dest_hash);
```

---

## 2. Published Destinations — declarative announce daemon

**Source:** `src/transport.rs` (`publish_destination`,
`unpublish_destination`, `published_destinations`,
the refresh sweep inside `Transport::jobs()`)
**FFI:** `transport_publish_destination`,
`transport_unpublish_destination`, `transport_is_published`

### What the app expresses

- "I want destination `X` to stay discoverable on the network with
  this `app_data`, refreshing every `N` seconds."
  (`Transport::publish_destination(hash, refresh_interval, app_data)`)
- "I no longer want `X` to be auto-announced."
  (`Transport::unpublish_destination(hash)`)

### What the system owns

- **Announce on opt-in.** With a `refresh_interval`, the first
  refresh sweep after `publish_destination` announces on each online
  interface not announced on within the period, so the app gets an
  announce as soon as it expresses intent.
- **Announce on interface up-edge.** When an interface transitions
  `online: false → true`, each published destination is announced once
  on that interface — unless it was already announced there within its
  period (see hold-off below). This covers: TCP reconnect, Wi-Fi join,
  cellular handover, app foreground. A cold start is not an up-edge for
  an interface registered already online.
- **Announce after a longer absence.** A node gives a returning TCP
  connection its addresses back for ten minutes (RNS 1.6; eight hours in
  1.5). One that was gone for longer (`LOST_CONNECTION_MEMORY_SECS`,
  counted from the last packet received on it) is announced on when it
  returns, inside the period too.
- **Announce when a Bluetooth link is back.** An RTNode forgets the phone as
  soon as the link ends, and takes no announce it has heard before. So the
  link that is back gets a new announce, which goes out on every interface
  (`InterfaceStub::forgets_at_once`). Where the phone has other connections,
  this stops at the fourth announce within the hour, so that two are left for
  a server that needs one.
- **Periodic refresh.** Every `refresh_interval` (per published dest)
  the destination is re-announced on every online non-access-point
  interface, with the `app_data` given to `publish_destination` (or the
  destination's default app_data).
- **One announce for all interfaces.** A new announce goes out on every
  online interface at once, as RNS sends it. An interface that comes up
  within the hour carries the same one. Nodes know it when they hear it
  again, so it counts once, and each node keeps the direct way to us. The
  sweep waits `UP_EDGE_GATHER_SECS` for interfaces that come up together.
- **What the nodes take.** An RNS 1.6 node takes six announces of an
  address that come less than an hour apart, refuses the next, and takes
  none until an hour after the last. A few minutes later it has dropped the
  count and takes six again. `src/own_announces.rs` keeps that count for each
  connection, and an announce the node would refuse waits until 65 minutes
  after the last, the application's own included. One without a network stamp
  counts for nothing, since the node drops it. The counts are kept in storage:
  an app closed and started again within ten minutes announces nothing on its
  TCP connections.
  Default guidance: 65 minutes for IN/SINGLE peer destinations. RNS counts
  an announce within an hour of the last one against the address. After
  five of those it passes on one an hour at most, and 1.6 makes no path
  from the others. 1.6 also drops a path nobody used after 105 minutes.
- **Hold-off.** Both automatic announces are held per destination AND
  per interface to one per period, counted from the last announce of
  that destination there, whoever sent it: `refresh_interval`, or
  `AUTO_ANNOUNCE_HOLDOFF_SECS` (6 h) when published without one (in
  which case only up-edges announce it), and never less than
  `own_announces::TARGET_SECS`. The application's own announces start a
  period and are not held to one. Nothing announces on
  down-edges, link close or decrypt failure.
- **Re-entrancy safety.** The refresh sweep snapshots state, drops
  the `TRANSPORT` lock, builds announce packets outside the lock, then
  re-acquires to update bookkeeping. Two known re-entrancy traps
  (`Transport::outbound` spinwait; `is_connected_to_shared_instance`
  re-locking) are documented in-code and must not be re-introduced.

### What the app must NOT do

- Do not call `Destination::announce()` directly from periodic
  timers — the daemon owns the schedule.
- Do not re-announce on your own network-change handler — that is
  what `set_interface_online(_, true)` already does.
- Do not assume `publish_destination` is one-shot — it is durable
  intent; calling it again with the same hash refreshes the entry.

### Reference contract

```rust
// At identity creation / app startup:
Transport::publish_destination(
    self_dest_hash,
    Some(Duration::from_secs(65 * 60)), // refresh interval
    Some(app_data_bytes),               // optional
);

// On identity teardown:
Transport::unpublish_destination(&self_dest_hash);
```

---

## 3. Interfaces — liveness contract

**Source:** `src/interfaces/*.rs`,
`Transport::set_interface_online`

### What every interface must guarantee

- **Honest `online` state.** `online: true` means: a packet handed to
  this interface in the next ~RTT will reach the wire. `online:
  false` means: drops are guaranteed; do not bother trying.
- **Up-edge notification.** Whenever an interface comes back from
  `false → true` (initial connect, reconnect after drop, manual
  enable), it must call `Transport::set_interface_online(name, true)`.
  This is what fires both the AppLinks re-trigger AND the published-
  destination up-edge announce (held to its period, see §2).
- **AutoInterface peers are the exception.** A spawned peer is
  registered online with `Transport::register_auto_interface_peer`,
  which fires the AppLinks re-trigger but is not an announce up-edge
  (the peer joins each published destination's schedule where it
  stands), and is removed with `Transport::deregister_auto_interface_peer`,
  which keeps its records of published destinations. A peer that flaps
  across the peering timeout (22 s, 27.5 s on Android), or returns after
  any absence, is never announced on for coming back
  (PARITY-AUDIT-1.5.2.md B41).
- **Down-edge notification.** Whenever an interface drops from
  `true → false`, it must call `Transport::set_interface_online(name,
  false)` so dependent subsystems can stop trying.
- **Liveness probing.** Each interface owns its own keepalive /
  watchdog discipline appropriate to its medium (TCP keepalive,
  RNode handshake ping, BLE GATT, etc.). The protocol layer above
  trusts `online`; if the medium is dead, the interface must say so.
  A TCP or Backbone client writes an empty HDLC frame every 60 seconds
  while it is online. It keeps a NAT mapping open and finds a dead peer.
- **One tunnel packet for each connection.** RNS 1.6 counts any other as a
  protocol violation, so `Transport::synthesize_tunnel` sends none on a
  connection that has carried one. A new connection must call
  `Transport::set_interface_online(name, true)` before it.

### What the runtime gives back in return

- AppLinks will not initiate establishment over an offline interface.
- Published destinations will not be announced to an offline
  interface.
- After an up-edge, published destinations not announced on that
  interface within their period are re-announced there (and, if
  AppLinks is in use, wanted links are re-established).

---

## 4. How the subsystems compose

A typical Retichat-style app boot:

```
1. StackRuntime brings up Reticulum and registers interfaces.
2. App generates / loads identity and registers selfDest.
3. App calls Transport::publish_destination(selfDest, 65 min).
4. App calls AppLinks::open(peerDest) for every durable peer.
5. App calls AppLinks::set_inbound_callback(peerDest, handler).
6. UI binds to AppLinks state stream (yellow/green/red per peer).
7. UI binds to interface online state (for global "connected" badge).
```

That is the entire wiring. From this point forward:

- The system announces selfDest correctly across iface flaps.
- The system establishes and maintains links to declared peers.
- The system retries deterministically on every legitimate
  re-trigger event, and stops retrying otherwise.
- The app only sees: link became ready / link failed / packet
  arrived.

---

## 5. Where to add the next subsystem

Future subsystems should follow the same template:

1. **Single declarative API** the app calls to express durable intent.
2. **System owns the strategy** (retries, refresh schedule, ordering,
   readiness, error recovery).
3. **Three-state surface** (trying / ready / failed) exposed back to
   the app so the UI can render without inventing its own state
   machine.
4. **Re-trigger events** are explicit and small in number
   (interface up-edge; relevant inbound traffic; explicit host
   `network_changed()`).
5. **No timeouts as configuration** — every wait is bounded by a
   real readiness signal, not a clock value the app might tune.

If a proposed subsystem cannot fit this template, it is probably an
imperative API, not a declarative one — reconsider the boundary
before shipping it.
