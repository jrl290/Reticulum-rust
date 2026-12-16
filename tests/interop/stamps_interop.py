#!/usr/bin/env python3
"""Network stamps against stock Reticulum, 1.6.2 or 1.5.2.

The Rust end is examples/stamps_interop.rs. Run through
tests/interop/stamps_run.sh, which builds it and calls `run` here.

  stamps_interop.py run  <rust_binary> <work_dir>    the orchestrator
  stamps_interop.py hub  <config_dir>                a stock transport node
  stamps_interop.py peer <config_dir>                a stock peer

The stock ends are the `rns` of the interpreter this runs on, with its default
checks: RNS 1.6.2 drops announces and path requests without a stamp and
refuses link requests without one. Every process is a TCP client of the hub.

  1  The peer takes in the Rust announce and gets its app data. 1.6.2 does so
     only once the announce is stamped, and gives the app data without it.
  2  The peer sends on a link to the Rust destination.
  3  Rust takes in the peer's announce, stamped with a stamp made by Rust and
     read by RNS from the file it was kept in.
  4  Rust sends on a link to the peer.
  5  A Rust process that started later asks for a path to the peer and sends.
  6  Through a hub that has heard nothing, a new peer asks for a path to the
     Rust destination, which answers.
  7  The same with stamps off. Against 1.6.2: no path, a refused link, and an
     announce that nobody hears, which is how every build before this one
     fares. Against 1.5.2 all of it works.

Exit 0 only if every step passes.
"""
import os
import shutil
import sys

from ratchet_interop import START_CEILING_S, Fail, Proc, claim_port, config, emit, hub, release_ports

APP_NAME, ASPECT, PEER_ASPECT = "interop", "stamps", "stamps_py"
STAMP_CEILING_S = 300   # 33 million hashes on average, and 1 search in 100 takes 5 times that


def peer(config_dir):
    import RNS
    RNS.Reticulum(config_dir)

    class Handler:
        aspect_filter = f"{APP_NAME}.{ASPECT}"
        receive_path_responses = True

        def received_announce(self, destination_hash, announced_identity, app_data, announce_packet_hash, is_path_response):
            emit(f"@@HEARD {destination_hash.hex()} app_data={(app_data or b'').hex()}")

    RNS.Transport.register_announce_handler(Handler())
    own = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE, APP_NAME, PEER_ASPECT)
    own.set_proof_strategy(RNS.Destination.PROVE_ALL)
    own.set_link_established_callback(
        lambda link: link.set_packet_callback(lambda data, packet: emit(f"@@RX {data.decode()}")))
    emit(f"@@DEST {own.hash.hex()} {own.identity.get_public_key().hex()} {own.name_hash.hex()} rns={RNS.__version__}")

    def send(destination_hash, text):
        destination = RNS.Destination(RNS.Identity.recall(destination_hash), RNS.Destination.OUT, RNS.Destination.SINGLE, APP_NAME, ASPECT)
        proven = []

        def up(link):
            receipt = RNS.Packet(link, text.encode()).send()
            receipt.set_delivery_callback(lambda r: (proven.append(1), emit(f"@@PROVEN {text}")))

        RNS.Link(destination, established_callback=up,
                 closed_callback=lambda link: None if proven else emit(f"@@REFUSED {text}"))

    for line in sys.stdin:
        words = line.split()
        if words[0] == "ANNOUNCE":
            own.announce(app_data=b"python")
        elif words[0] == "PATH":
            found = RNS.Transport.await_path(bytes.fromhex(words[1]), timeout=5)
            emit(f"@@{'PATH' if found else 'NOPATH'} {words[1]}")
        elif words[0] == "LINK":
            send(bytes.fromhex(words[1]), words[2])
        elif words[0] == "QUIT":
            os._exit(0)


def run(rust_bin, work):
    py, me = sys.executable, os.path.abspath(__file__)
    procs, passed = [], []
    port = claim_port()

    def start(name, cmd, transport=False):
        folder = os.path.join(work, name)
        # A hub in gateway mode asks on for the paths it does not know.
        config(folder, port, transport, "gateway" if transport else None)
        procs.append(Proc(name, [*cmd[:-1], folder, *cmd[-1]], work))
        return procs[-1]

    def start_hub(name):
        started = start(name, [py, me, "hub", []], transport=True)
        started.expect(r"^HUB ready", f"{name} ready", START_CEILING_S)
        started.expect(r"^@@PEERS 0$", f"{name} listening", START_CEILING_S)
        return started

    def start_peer(name):
        started = start(name, [py, me, "peer", []])
        found = started.expect(r"^@@DEST (\S+) (\S+) (\S+) rns=(\S+)", f"{name} ready", START_CEILING_S)
        return started, *found.groups()

    def start_rust(name, stamping):
        started = start(name, [rust_bin, [stamping]])
        return started, started.expect(r"^@@DEST (\S+)", f"{name} ready", START_CEILING_S).group(1)

    def sends(sender, receiver, destination, text):
        sender.send(f"LINK {destination} {text}")
        receiver.expect(rf"^@@RX {text}$", f"{text} arrives", 20)
        sender.expect(rf"^@@PROVEN {text}\b", f"{text} is proven", 5, rf"^@@REFUSED {text}$")

    def step(text):
        passed.append(text)
        emit(f"PASS  {len(passed)}: {text}")

    try:
        first_hub = start_hub("hub")
        stock, stock_dest, stock_key, stock_name, version = start_peer("peer")
        checks = tuple(int(n) for n in version.split(".")[:2]) >= (1, 6)
        emit(f"stock RNS {version}, {'which asks for stamps' if checks else 'which knows no stamps'}")
        rust, rust_dest = start_rust("rust", "all")

        heard = stock.expect(rf"^@@HEARD {rust_dest} app_data=(\S*)", "the peer hears Rust", STAMP_CEILING_S).group(1)
        if heard != b"rust".hex():
            raise Fail(f"the peer got the app data {heard}")
        if not checks:
            # The announce before the stamp was made, then the one with it.
            heard = stock.expect(rf"^@@HEARD {rust_dest} app_data=(\S*)", "the peer hears Rust again", STAMP_CEILING_S).group(1)
            if not heard.startswith(b"rust".hex() + "c100") or len(heard) != 2 * (4 + 18):
                raise Fail(f"the peer got the app data {heard}")
        step("the peer takes in the Rust announce")

        sends(stock, rust, rust_dest, "python-to-rust")
        step("the peer sends on a link to Rust")

        rust.send(f"KEEP {stock_dest} {stock_key} {stock_name}")
        rust.expect(rf"^@@KEPT {stock_dest}$", "the peer's stamp is made", STAMP_CEILING_S)
        stamps = os.path.join(work, "peer", "storage", "stamps")
        os.makedirs(stamps, exist_ok=True)
        shutil.copy(os.path.join(work, "rust", "storage", "stamps", f"{stock_dest}.dstamp"), stamps)
        stock.send("ANNOUNCE")
        rust.expect(rf"^@@HEARD {stock_dest} app_data={b'python'.hex()} link_cost={3200 if checks else 'none'}$", "Rust hears the peer")
        step("Rust takes in the peer's announce, its app data and its link cost")

        sends(rust, stock, stock_dest, "rust-to-python")
        step("Rust sends on a link to the peer")

        late, _ = start_rust("late", "all")
        late.send(f"PATH {stock_dest}")
        late.expect(rf"^@@PATH {stock_dest}$", "the hub answers a later Rust process", 10, rf"^@@NOPATH {stock_dest}$")
        sends(late, stock, stock_dest, "late-to-python")
        step("a Rust process that started later gets a path and sends")

        first_hub.stop()
        procs.remove(first_hub)
        second_hub = start_hub("hub-2")
        second_hub.expect(r"^@@PEERS 3$", "all three are back", 60)
        new, *_ = start_peer("new-peer")
        new.send(f"PATH {rust_dest}")
        new.expect(rf"^@@PATH {rust_dest}$", "Rust answers for its own address", 10, rf"^@@NOPATH {rust_dest}$")
        sends(new, rust, rust_dest, "new-to-rust")
        step("Rust answers a path request for its own address")

        plain, plain_dest = start_rust("plain", "off")
        plain.send(f"PATH {stock_dest}")
        answer = plain.expect(rf"^@@(PATH|NOPATH) {stock_dest}$", "an unstamped path request", 10).group(1)
        if answer != ("NOPATH" if checks else "PATH"):
            raise Fail(f"an unstamped path request gave {answer}")
        heard = rf"^@@HEARD {plain_dest} "
        if checks:
            stock.send("ANNOUNCE")
            plain.expect(rf"^@@HEARD {stock_dest} ", "the peer's announce reaches the unstamped process")
            plain.send(f"LINK {stock_dest} plain-to-python")
            plain.expect(r"^@@REFUSED plain-to-python", "an unstamped link is refused", 60, r"^@@PROVEN")
            if new.between(0, new.mark(), heard):
                raise Fail("an unstamped announce was taken in")
            step("without stamps: no path, a refused link, an unheard announce")
        else:
            sends(plain, stock, stock_dest, "plain-to-python")
            new.expect(heard, "the unstamped announce is heard")
            step("without stamps: all three work")
        return 0
    except Fail as failure:
        emit(f"FAIL  {len(passed) + 1}: {failure}")
        for p in procs:
            emit(f"--- last lines of {p.name}")
            for line in p.tail(12):
                emit(f"    {line[:200]}")
        return 1
    finally:
        for p in procs:
            p.stop()
        release_ports()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "hub":
        hub(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "peer":
        peer(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "run":
        sys.exit(run(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3])))
    else:
        sys.exit(__doc__)
