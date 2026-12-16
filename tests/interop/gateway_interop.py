#!/usr/bin/env python3
"""rnsd of this crate as the gateway of stock Reticulum devices.

Run through tests/interop/gateway_run.sh, which builds it and calls `run` here.

  gateway_interop.py run  <rnsd> <work_dir>    the orchestrator
  gateway_interop.py node <config_dir>         a stock transport node
  gateway_interop.py peer <config_dir>         a stock device

The stock ends are the `rns` of the interpreter this runs on, with its default
settings. A connection marked x can be cut:

  near --x-- gateway --x-- node ---- far

  1  Each device hears the other's announce and sends to it on a link.
  2  near's connection is cut and comes back. The gateway gives near its routes
     back, so far reaches near though near announces nothing.
  3  The gateway's own connection is cut and comes back, and far still reaches
     near.
  4  far stops answering, and near's link to it fails. The gateway asks node for
     another way. RNS 1.6 drops that question if it has no stamp.
  5  The gateway is started again with nothing in its storage, and near asks it
     for the path to far. The gateway passes near's question on, stamp and all.

Exit 0 only if every step passes and no stock end counted a protocol violation.
"""
import os
import shutil
import signal
import sys
import time

from announce_limit import Line
from ratchet_interop import START_CEILING_S, Fail, Proc, claim_port, emit, release_ports

STAMP_CEILING_S = 300
BACK_CEILING_S = 30     # a stock device tries its connection again every 5 s


def tell_violations():
    from RNS.Interfaces.Interface import Interface
    violation = Interface.protocol_violation

    def told(self, *args, **kwargs):
        emit(f"@@VIOLATION {self}: {args[0] if args else kwargs.get('description')}")
        return violation(self, *args, **kwargs)

    Interface.protocol_violation = told


def node(config_dir):
    import RNS
    from RNS.Interfaces.Interface import Interface
    tell_violations()
    received_path_request = Interface.received_path_request

    def asked(self, *args, **kwargs):   # called once a path request has passed every check
        emit(f"@@ASKED {self}")
        return received_path_request(self, *args, **kwargs)

    Interface.received_path_request = asked
    RNS.Reticulum(config_dir)
    emit(f"@@NODE rns={RNS.__version__}")
    for line in sys.stdin:
        if line.strip() == "QUIT":
            os._exit(0)


def peer(config_dir):
    import RNS
    tell_violations()
    RNS.Reticulum(config_dir)

    class Handler:
        aspect_filter = "interop.gateway"
        receive_path_responses = True

        def received_announce(self, destination_hash, announced_identity, app_data, announce_packet_hash, is_path_response):
            emit(f"@@HEARD {destination_hash.hex()}")

    RNS.Transport.register_announce_handler(Handler())
    own = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE, "interop", "gateway")
    own.set_proof_strategy(RNS.Destination.PROVE_ALL)
    own.set_link_established_callback(
        lambda link: link.set_packet_callback(lambda data, packet: emit(f"@@RX {data.decode()}")))
    emit(f"@@DEST {own.hash.hex()}")

    def send(destination_hash, text):
        destination = RNS.Destination(RNS.Identity.recall(destination_hash), RNS.Destination.OUT, RNS.Destination.SINGLE,
                                      "interop", "gateway")
        proven = []

        def up(link):
            receipt = RNS.Packet(link, text.encode()).send()
            receipt.set_delivery_callback(lambda r: (proven.append(1), emit(f"@@PROVEN {text}")))

        RNS.Link(destination, established_callback=up,
                 closed_callback=lambda link: None if proven else emit(f"@@REFUSED {text}"))

    for line in sys.stdin:
        words = line.split()
        if words[0] == "ANNOUNCE":
            own.announce()
        elif words[0] == "PATH":
            found = RNS.Transport.await_path(bytes.fromhex(words[1]), timeout=10)
            emit(f"@@{'PATH' if found else 'NOPATH'} {words[1]}")
        elif words[0] == "FORGET":
            RNS.Transport.expire_path(bytes.fromhex(words[1]))
            RNS.Transport.path_table.pop(bytes.fromhex(words[1]), None)
            emit(f"@@FORGOTTEN {words[1]}")
        elif words[0] == "LINK":
            send(bytes.fromhex(words[1]), words[2])
        elif words[0] == "QUIT":
            os._exit(0)


def config(folder, transport, *interfaces):
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "config"), "w") as f:
        f.write(f"""[reticulum]
  enable_transport = {transport}
  share_instance = False

[logging]
  loglevel = {os.environ.get('INTEROP_LOGLEVEL', '3')}

[interfaces]
""" + "".join(f"  [[{name}]]\n" + "".join(f"    {line}\n" for line in lines) + "    enabled = True\n" for name, *lines in interfaces))


def server(name, port, *more):
    return (name, "type = TCPServerInterface", "listen_ip = 127.0.0.1", f"listen_port = {port}", *more)


def client(name, port):
    return (name, "type = TCPClientInterface", "target_host = 127.0.0.1", f"target_port = {port}")


def run(rnsd, work):
    py, me = sys.executable, os.path.abspath(__file__)
    procs, passed = [], []
    gateway_port, node_port = claim_port(), claim_port()
    near_line, gateway_line = Line(gateway_port), Line(node_port)

    def start(name, cmd):
        procs.append(Proc(name, cmd, work))
        return procs[-1]

    def start_gateway(name):
        # In gateway mode it asks on for what its devices ask. -vvv: it says what it does with a tunnel packet.
        folder = os.path.join(work, "gateway")
        config(folder, True, server("Devices", gateway_port, "mode = gateway"), client("Out", gateway_line.port))
        started = start(name, [rnsd, "--config", folder, "-vvv"])
        started.expect(r"Started rnsd-rust", f"{name} ready", START_CEILING_S)
        return started

    def start_peer(name, port):
        folder = os.path.join(work, name)
        config(folder, False, client("Way in", port))
        started = start(name, [py, "-B", me, "peer", folder])
        return started, started.expect(r"^@@DEST (\S+)", f"{name} ready", START_CEILING_S).group(1)

    def sends(sender, receiver, destination, text, arrives=20):
        sender.send(f"LINK {destination} {text}")
        receiver.expect(rf"^@@RX {text}$", f"{text} arrives", arrives)
        sender.expect(rf"^@@PROVEN {text}\b", f"{text} is proven", 5, rf"^@@REFUSED {text}$")

    def step(text):
        passed.append(text)
        emit(f"PASS  {len(passed)}: {text}")

    try:
        config(os.path.join(work, "node"), True, server("Clients", node_port))
        stock = start("node", [py, "-B", me, "node", os.path.join(work, "node")])
        version = stock.expect(r"^@@NODE rns=(\S+)", "node ready", START_CEILING_S).group(1)
        checks = tuple(int(n) for n in version.split(".")[:2]) >= (1, 6)
        emit(f"stock RNS {version}")
        near_line.restore()
        gateway_line.restore()
        gateway = start_gateway("gateway-1")
        far, far_dest = start_peer("far", node_port)
        near, near_dest = start_peer("near", near_line.port)

        for a, a_dest, b in ((near, near_dest, far), (far, far_dest, near)):
            a.send("ANNOUNCE")
            b.expect(rf"^@@HEARD {a_dest}$", f"{b.name} hears {a.name}", STAMP_CEILING_S)
        sends(far, near, near_dest, "far-to-near")
        sends(near, far, far_dest, "near-to-far")
        step("each device hears the other's announce and sends to it")

        heard = far.mark()
        near_line.cut()
        gateway.expect(r"TCP read loop exited", "the gateway loses near", 10)
        near_line.restore()
        gateway.expect(r"Tunnel endpoint restored", "near's routes come back", BACK_CEILING_S, r"Invalid tunnel")
        sends(far, near, near_dest, "after-near-was-away")
        step("a device that comes back has its routes back")

        gateway_line.cut()
        gateway_line.restore()
        gateway.expect(r"TCP reconnected successfully", "the gateway is back", BACK_CEILING_S)
        time.sleep(1)   # its tunnel packet is on the way, of which the node says nothing
        sends(far, near, near_dest, "after-the-gateway-was-away")
        if far.between(heard, far.mark(), rf"^@@HEARD {near_dest}$"):
            raise Fail("near announced again")
        step("and after the gateway itself was away")

        far.p.send_signal(signal.SIGSTOP)
        asked = stock.mark()
        near.send(f"LINK {far_dest} to-nobody")
        near.expect(r"^@@REFUSED to-nobody$", "near's link fails", 60)
        stock.cursor = max(stock.cursor, asked)
        stock.expect(r"^@@ASKED ", "the gateway asks for another way", 30)
        far.p.send_signal(signal.SIGCONT)
        step("the gateway's own question is taken")

        gateway.stop()
        procs.remove(gateway)
        shutil.rmtree(os.path.join(work, "gateway", "storage"))
        near_line.cut()
        near_line.restore()
        gateway_line.cut()
        gateway_line.restore()
        gateway = start_gateway("gateway-2")
        near.send(f"FORGET {far_dest}")
        near.expect(rf"^@@FORGOTTEN {far_dest}$", "near has no path")
        for attempt in range(BACK_CEILING_S // 10):
            near.send(f"PATH {far_dest}")
            if near.expect(rf"^@@(PATH|NOPATH) {far_dest}$", "near asks for a path", 15).group(1) == "PATH":
                break
        else:
            raise Fail("near got no path to far")
        sends(near, far, far_dest, "by-a-new-path")
        step("a device's question is passed on")

        # RNS 1.5.2 takes a request with a stamp, as 1.6 sends it too, but counts one.
        told = [f"{p.name}: {line}" for p in (stock, near, far) for line in p.between(0, p.mark(), r"^@@VIOLATION ")]
        told = sorted({line for line in told if checks or "Excessive path request tag size" not in line})
        if told:
            raise Fail("; ".join(told[:5]))
        step("no stock end counted a protocol violation")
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
            if p.p.poll() is None:
                p.p.send_signal(signal.SIGCONT)
            p.stop()
        near_line.cut()
        gateway_line.cut()
        release_ports()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "node":
        node(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == "peer":
        peer(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "run":
        sys.exit(run(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3])))
    else:
        sys.exit(__doc__)
