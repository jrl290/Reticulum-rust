#!/usr/bin/env python3
"""A day of announces at three stock RNS 1.6 nodes linked to each other.

An RNS 1.6 node with its default settings takes six announces of an address
that come less than an hour apart. It refuses the next ones until an hour after
the last it took, and makes no path from those. Nodes linked to each other pass
announces on, so each one counts what was announced at any of them.

Nine phones are clients of all three nodes. Each is an examples/announce_limit.rs
that publishes one address every 65 minutes. They are opened, closed and cut off
as in `lives` below. The nodes are the `rns` of the interpreter this runs on.
All clocks are put ahead together, 25 seconds at a time, so eight hours take
about a quarter of an hour.

  announce_limit.py run <work_dir> <binary>   the orchestrator
  announce_limit.py hub <config_dir>          a stock transport node

For each phone, over the time it was open and connected:

  direct    part of the time a node had the path to the phone's own connection,
            over the three nodes
  reached   the same with a path that leads there through another of the nodes
  refused   announces that nodes refused
  count     the highest count of announces too soon at any node (refused over 5)

Exit 0 only if no node refused an announce or counted a protocol violation, and
every phone that is opened no more often than the nodes allow was reached.
"""
import collections
import json
import mmap
import os
import signal
import socket
import struct
import sys
import threading
import time

from ratchet_interop import START_CEILING_S, Fail, Proc, claim_port, emit, release_ports

HUBS = ("one", "two", "three")
STEP_S = 25            # less than the minute after which a pause counts as sleep
STEP_PAUSE_S = 0.3     # the jobs of both stacks run every 0.25 s
SETTLE_S = 2.5         # a phone that comes up gathers its connections for 1 s
STAMP_CEILING_S = 300


def lives(hours):
    """What each phone does, as (minute, event), and whether the nodes allow
    an announce each time."""
    end = hours * 60

    def opened(every, minutes, start=0, until=end):
        return [e for t in range(start, until, every) for e in ((t, "open"), (t + minutes, "close"))]

    def signal_lost(every, minutes):
        return [(0, "open")] + [e for t in range(every, end, every) for e in ((t, "lose"), (t + minutes, "regain"))]

    looks = [0, 4, 15, 47, 110, 118, 175, 240, 243, 300, 390, 391 + 4, 450]
    return {
        "open all day": ([(0, "open")], True),
        "opened every 90 minutes": (opened(90, 2), True),
        "opened 13 times in a day": ([e for t in looks if t < end for e in ((t, "open"), (t + 3, "close"))], True),
        "opened every 5 minutes for an hour, then every 70": (opened(5, 1, 0, 60) + opened(70, 2, 75), True),
        "signal lost for 1 minute in every 7": (signal_lost(7, 1), True),
        "signal lost for 15 minutes in every 40": (signal_lost(40, 15), False),
        "opened every 60 minutes": (opened(60, 2), False),     # a second more or less decides whether it counts
        "opened every 45 minutes": (opened(45, 2), False),
        "opened every 12 minutes": (opened(12, 1), False),
    }


# --- the clock ---------------------------------------------------------------

class Clock:
    """Puts the wall clock of this run's child processes ahead: the stock ones call follow_clock,
    and a binary is started by `command`, with announce_limit_clock.c loaded."""

    def __init__(self, work):
        self.ahead = 0.0
        path = os.path.join(work, "clock")
        with open(path, "wb") as f:
            f.write(struct.pack("d", 0.0))
        with open(path, "r+b") as f:
            self.page = mmap.mmap(f.fileno(), 8)
        os.environ["ANNOUNCE_LIMIT_CLOCK"] = path
        self.command = ["/usr/bin/env", f"DYLD_INSERT_LIBRARIES={os.path.join(work, 'clock.dylib')}"]

    def forward(self, seconds):
        self.ahead += seconds
        self.page[:8] = struct.pack("d", self.ahead)


def follow_clock():
    with open(os.environ["ANNOUNCE_LIMIT_CLOCK"], "rb") as f:
        ahead = mmap.mmap(f.fileno(), 8, prot=mmap.PROT_READ)
    real_time = time.time
    time.time = lambda: real_time() + struct.unpack("d", ahead[:8])[0]


# --- the nodes ---------------------------------------------------------------

def hub(config_dir):
    follow_clock()
    import RNS
    from RNS.Interfaces.Interface import Interface
    from RNS.Storage import AnnounceRateTable

    violations = collections.Counter()
    violation = Interface.protocol_violation

    def counted_violation(self, description=None, level=None):
        violations[f"{self}: {description}"] += 1
        return violation(self, description, level)

    refused, highest = collections.Counter(), collections.Counter()
    check_and_update = AnnounceRateTable.check_and_update

    def counted_check(self, destination_hash, *args):
        blocked = check_and_update(self, destination_hash, *args)
        address = destination_hash.hex()
        refused[address] += bool(blocked)
        highest[address] = max(highest[address], self._viol[self._index[destination_hash]])
        return blocked

    Interface.protocol_violation, AnnounceRateTable.check_and_update = counted_violation, counted_check
    RNS.Reticulum(config_dir)
    node = RNS.Transport
    emit(f"@@HUB {node.identity.hash.hex()} rns={RNS.__version__}")
    for line in sys.stdin:
        words = line.split()
        if words[0] == "ROUTES":
            found = {}
            for address in words[1:]:
                destination_hash = bytes.fromhex(address)
                if node.has_path(destination_hash):
                    found[address] = (node.hops_to(destination_hash), node.next_hop(destination_hash).hex(),
                                      str(node.next_hop_interface(destination_hash)))
            emit("@@ROUTES " + json.dumps(found))
        elif words[0] == "COUNTS":
            emit("@@COUNTS " + json.dumps({"violations": violations, "refused": refused, "highest": highest}))
        elif words[0] == "QUIT":
            os._exit(0)


# --- the phones --------------------------------------------------------------

class Line:
    """A phone's connection to one node, which can be cut."""

    def __init__(self, hub_port):
        self.port, self.hub_port = claim_port(), hub_port
        self.listener, self.sockets, self.node_sees = None, [], None
        self.lock = threading.Lock()

    def restore(self):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", self.port))
        listener.listen()
        self.listener = listener
        threading.Thread(target=self._accept, args=(listener,), daemon=True).start()

    def cut(self):
        with self.lock:
            listener, self.listener = self.listener, None
            sockets, self.sockets, self.node_sees = self.sockets, [], None
        for s in [listener, *sockets]:
            if s:
                self._close(s)

    @staticmethod
    def _close(s):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        s.close()

    def _accept(self, listener):
        while True:
            try:
                phone, _ = listener.accept()
            except OSError:
                return
            try:
                node = socket.create_connection(("127.0.0.1", self.hub_port))
            except OSError:     # it is down
                phone.close()
                continue
            with self.lock:
                self.sockets, self.node_sees = [phone, node], node.getsockname()[1]
            for a, b in ((phone, node), (node, phone)):
                threading.Thread(target=self._pump, args=(a, b), daemon=True).start()

    def _pump(self, a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
        except OSError:
            pass
        self._close(a)
        self._close(b)


class Phone:
    def __init__(self, name, events, allowed, number, work, command, hub_ports):
        self.name, self.events, self.allowed, self.command = name, events, allowed, command
        self.folder = os.path.join(work, f"phone-{number}")
        self.logs = os.path.join(self.folder, "runs")
        os.makedirs(self.logs)
        self.lines = [Line(port) for port in hub_ports]
        self.proc, self.runs, self.signal, self.address = None, 0, True, None
        self.open_s, self.direct_s, self.reached_s = 0.0, 0.0, 0.0

    def start(self, with_lines):
        interfaces = "".join(f"""  [[{hub}]]
    type = TCPClientInterface
    target_host = 127.0.0.1
    target_port = {line.port}
    enabled = true
""" for hub, line in zip(HUBS, self.lines)) if with_lines else ""
        with open(os.path.join(self.folder, "config"), "w") as f:
            f.write(config(False, interfaces))
        self.runs += 1
        self.proc = Proc(f"run-{self.runs}", [*self.command, self.folder], self.logs)
        self.address = self.proc.expect(r"^@@DEST (\S+)", f"{self.name} starts", STAMP_CEILING_S).group(1)

    def kill(self):
        """As the system closes an app."""
        self.proc.p.send_signal(signal.SIGKILL)
        self.proc.p.wait()
        self.proc.err.close()
        self.proc = None

    def do(self, event):
        if event == "open":
            for line in self.lines:
                line.restore()
            self.start(True)
        elif event == "close":
            self.kill()
            for line in self.lines:
                line.cut()
        elif event == "lose":
            self.signal = False
            for line in self.lines:
                line.cut()
        else:
            self.signal = True
            for line in self.lines:
                line.restore()
            self.proc.send("NUDGE")
        return event in ("open", "regain")


def config(transport, interfaces):
    return f"""[reticulum]
  enable_transport = {transport}
  share_instance = false

[logging]
  loglevel = {os.environ.get('INTEROP_LOGLEVEL', '3')}

[interfaces]
{interfaces}"""


# --- the day -----------------------------------------------------------------

def run(work, binary):
    hours = int(os.environ.get("ANNOUNCE_LIMIT_HOURS", "8"))
    clock, started = Clock(work), time.time()
    hubs, phones = [], []

    def now():
        return time.time() - started + clock.ahead

    try:
        ports = [claim_port() for _ in HUBS]
        ids = []
        for i, name in enumerate(HUBS):
            folder = os.path.join(work, f"hub-{name}")
            os.makedirs(folder)
            links = "".join(f"""  [[to {HUBS[j]}]]
    type = TCPClientInterface
    target_host = 127.0.0.1
    target_port = {ports[j]}
    enabled = true
""" for j in range(i))
            with open(os.path.join(folder, "config"), "w") as f:
                f.write(config(True, f"""  [[clients]]
    type = TCPServerInterface
    listen_ip = 127.0.0.1
    listen_port = {ports[i]}
    enabled = true
{links}"""))
            proc = Proc(f"hub-{name}", [sys.executable, "-B", os.path.abspath(__file__), "hub", folder], work)
            hubs.append(proc)
            found = proc.expect(r"^@@HUB (\S+) rns=(\S+)", f"node {name} starts", START_CEILING_S)
            ids.append(found.group(1))
        emit(f"three nodes, stock RNS {found.group(2)}")

        command = [*clock.command, binary]
        for number, (name, (events, allowed)) in enumerate(lives(hours).items()):
            phone = Phone(name, events, allowed, number, work, command, ports)
            phones.append(phone)
            # Its identity and announce stamp, before it has a connection.
            phone.start(False)
            phone.kill()
        addresses = " ".join(phone.address for phone in phones)
        ports_of = collections.defaultdict(str)

        def sample(seconds):
            if seconds <= 0:
                return
            routes = []
            for proc in hubs:
                proc.send(f"ROUTES {addresses}")
            for proc in hubs:
                routes.append(json.loads(proc.expect(r"^@@ROUTES (.*)", "the nodes' paths").group(1)))

            def reached(i, phone, passed=()):
                hops, via, interface = routes[i].get(phone.address, (None, None, None))
                if hops is None or i in passed:
                    return False
                if hops == 1:
                    return interface.endswith(f":{phone.lines[i].node_sees}]")
                return via in ids and reached(ids.index(via), phone, (*passed, i))

            for phone in phones:
                for line in phone.lines:
                    if line.node_sees:
                        ports_of[line.node_sees] = phone.name
                if phone.proc is None or not phone.signal:
                    continue
                phone.open_s += seconds
                for i in range(len(hubs)):
                    here = reached(i, phone)
                    phone.reached_s += seconds * here / len(hubs)
                    phone.direct_s += seconds * (here and routes[i][phone.address][0] == 1) / len(hubs)

        # Each phone a little after the one before, as a node holds back
        # announces that reach it several to the second.
        day = sorted(((minute * 60 + 15 * number, number, event)
                      for number, phone in enumerate(phones) for minute, event in phone.events), key=lambda e: e[0])
        day.append((hours * 3600, None, None))
        begun = now()
        sampled = begun
        for at, number, event in day:
            while (left := at - (now() - begun)) > 0:
                clock.forward(min(STEP_S, left))
                time.sleep(STEP_PAUSE_S)
                here = now()
                sample(here - sampled)
                sampled = here
            if event:
                if phones[number].do(event):
                    time.sleep(SETTLE_S)
                sampled = now()

        counts = []
        for proc in hubs:
            proc.send("COUNTS")
            counts.append(json.loads(proc.expect(r"^@@COUNTS (.*)", "the nodes' counts").group(1)))
        emit(f"{'':48} {'open':>7} {'direct':>7} {'reached':>8} {'refused':>8} {'count':>6}")
        failed = []
        for phone in phones:
            refused = sum(c["refused"].get(phone.address, 0) for c in counts)
            highest = max(c["highest"].get(phone.address, 0) for c in counts)
            direct, reached = (100 * s / phone.open_s for s in (phone.direct_s, phone.reached_s))
            emit(f"{phone.name:48} {phone.open_s / 3600:5.1f} h {direct:6.1f}% {reached:7.1f}% {refused:8} {highest:6}")
            if refused:
                failed.append(f"{phone.name}: {refused} announces were refused")
            if phone.allowed and reached < 99:
                failed.append(f"{phone.name}: reached {reached:.1f}% of the time")
        violations = collections.Counter()
        for c in counts:
            for text, n in c["violations"].items():
                interface, _, what = text.partition("]: ")
                port = interface.rpartition(":")[2]
                violations[f"{ports_of.get(int(port)) if port.isdigit() else None or 'between the nodes'}: {what}"] += n
        for text, n in violations.items():
            failed.append(f"{n} protocol violations, {text}")
        for text in failed:
            emit(f"FAIL  {text}")
        if not failed:
            emit("PASS  no announce was refused, no protocol violation")
        return 1 if failed else 0
    except Fail as failure:
        emit(f"FAIL  {failure}")
        return 1
    finally:
        for phone in phones:
            if phone.proc:
                phone.kill()
            for line in phone.lines:
                line.cut()
        for proc in hubs:
            proc.stop()
        release_ports()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "hub":
        hub(sys.argv[2])
    elif len(sys.argv) == 4 and sys.argv[1] == "run":
        sys.exit(run(os.path.abspath(sys.argv[2]), os.path.abspath(sys.argv[3])))
    else:
        sys.exit(__doc__)
