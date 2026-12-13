"""
The attack lab: real traffic and real attacks that never leave this computer.

Everything happens on LOOPBACK, the network inside the operating system (127.0.0.0/8, RFC 1122).
Packets sent there are turned around by the TCP/IP stack and never reach a network card, so the
lab cannot touch anybody else. Any 127.x.y.z address works without configuration, which lets one
laptop play several hosts:

    127.0.0.10       the victim: a small web server (port 8080) and a login server (port 2121)
    127.0.0.21-24    ordinary users loading pages
    127.0.0.61 up    a new address for every attack, so each alert can be traced to the attack behind it

These are real TCP connections through the real kernel, unlike the demo recording, whose packets
were written by a script. SAFETY: the target address is a constant. There is deliberately no way
to pass another one in, and connect() refuses anything outside 127.0.0.0/8.
"""
from __future__ import annotations

import ipaddress
import random
import selectors
import socket
import threading
import time
from collections.abc import Callable

VICTIM = "127.0.0.10"
USERS = ["127.0.0.21", "127.0.0.22", "127.0.0.23", "127.0.0.24"]
WEB_PORT, LOGIN_PORT = 8080, 2121
BPF = f"host {VICTIM} and (tcp or udp)"          # the lab records the victim's traffic and nothing else
LOOPBACK = ipaddress.ip_network("127.0.0.0/8")


def connect(source: str, port: int, timeout: float = 5.0) -> socket.socket:
    """A TCP connection from one lab address to the victim. The only place the lab opens connections."""
    if ipaddress.ip_address(VICTIM) not in LOOPBACK or ipaddress.ip_address(source) not in LOOPBACK:
        raise RuntimeError("the attack lab only works inside 127.0.0.0/8")
    return socket.create_connection((VICTIM, port), timeout=timeout, source_address=(source, 0))


# ---------------------------------------------------------------- the victim
class Victim:
    """Two tiny servers. One thread per connection: simple, and itself open to the slow attack."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._servers: list[socket.socket] = []
        self.requests = self.logins = 0

    def start(self) -> None:
        for port, handler in ((WEB_PORT, self._web), (LOGIN_PORT, self._login)):
            try:
                s = socket.create_server((VICTIM, port), backlog=256)
            except OSError as exc:
                self.stop()
                raise RuntimeError(f"port {port} on {VICTIM} is already in use: {exc}") from exc
            s.settimeout(0.3)
            self._servers.append(s)
            threading.Thread(target=self._accept, args=(s, handler), daemon=True, name=f"victim-{port}").start()

    def stop(self) -> None:
        self._stop.set()
        for s in self._servers:
            s.close()

    def _accept(self, server: socket.socket, handler: Callable[[socket.socket], None]) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn, handler), daemon=True).start()

    @staticmethod
    def _serve(conn: socket.socket, handler: Callable[[socket.socket], None]) -> None:
        with conn:
            conn.settimeout(60)
            try:
                handler(conn)
            except OSError:                       # the client went away
                pass

    def _web(self, conn: socket.socket) -> None:
        buf = b""
        while not self._stop.is_set():
            while b"\r\n\r\n" not in buf:
                data = conn.recv(4096)
                if not data:
                    return
                buf += data
            _, buf = buf.split(b"\r\n\r\n", 1)
            self.requests += 1
            time.sleep(random.uniform(0.005, 0.04))                    # looking the page up
            body = b"x" * random.randint(800, 12_000)
            conn.sendall(b"HTTP/1.1 200 OK\r\nServer: lab\r\nContent-Length: %d\r\n\r\n" % len(body) + body)

    def _login(self, conn: socket.socket) -> None:
        """FTP-style login that always says no."""
        conn.sendall(b"220 (vsFTPd 3.0.3)\r\n")
        for line in conn.makefile("rb"):
            if line.startswith(b"USER"):
                conn.sendall(b"331 Please specify the password.\r\n")
            elif line.startswith(b"PASS"):
                self.logins += 1
                time.sleep(random.uniform(0.2, 0.5))                   # real servers slow failed logins down
                conn.sendall(b"530 Login incorrect.\r\n")
            else:
                conn.sendall(b"221 Goodbye.\r\n")
                return


# ---------------------------------------------------------------- ordinary users
def browse(source: str) -> None:
    """One page visit: a few requests on one connection, with reading pauses."""
    with connect(source, WEB_PORT) as s:
        for _ in range(random.randint(1, 4)):
            s.sendall(b"GET /page%d HTTP/1.1\r\nHost: lab.local\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n"
                      % random.randint(1, 99))
            read_reply(s)
            time.sleep(random.uniform(0.1, 0.9))


def read_reply(s: socket.socket) -> None:
    buf = b""
    while b"\r\n\r\n" not in buf:
        data = s.recv(65536)
        if not data:
            return
        buf += data
    head, body = buf.split(b"\r\n\r\n", 1)
    left = int(head.rsplit(b"Content-Length: ", 1)[1].split(b"\r\n")[0]) - len(body)
    while left > 0:
        left -= len(s.recv(65536)) or left


# ---------------------------------------------------------------- the attacks
def port_scan(source: str, stop: threading.Event) -> str:
    """TCP connect scan: try 200 ports, see which ones answer. (nmap -sT does the same.)"""
    ports = random.sample(range(1, 1024), 198) + [WEB_PORT, LOGIN_PORT]
    random.shuffle(ports)
    opened = []
    for i in range(0, len(ports), 20):                                 # 20 ports at a time
        if stop.is_set():
            break
        with selectors.DefaultSelector() as sel:
            for port in ports[i:i + 20]:
                s = socket.socket()
                s.setblocking(False)
                s.bind((source, 0))
                s.connect_ex((VICTIM, port))
                sel.register(s, selectors.EVENT_WRITE, port)
            time.sleep(0.15)
            opened += [k.data for k, _ in sel.select(0) if k.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0]
            for k in list(sel.get_map().values()):
                k.fileobj.close()
    return f"Tried {len(ports)} ports, found {len(opened)} open: {', '.join(map(str, sorted(opened)))}"


def password_guessing(source: str, stop: threading.Event) -> str:
    """Tries common passwords on the login server, three per connection, as FTP guessing tools do."""
    words = ["123456", "password", "admin", "qwerty", "letmein", "welcome", "monkey", "dragon"]
    tried = 0

    def worker() -> None:
        nonlocal tried
        for _ in range(4):
            if stop.is_set():
                return
            with connect(source, LOGIN_PORT) as s:
                f = s.makefile("rb")
                f.readline()
                for _ in range(3):
                    s.sendall(b"USER admin\r\n")
                    f.readline()
                    s.sendall(b"PASS %s\r\n" % random.choice(words).encode())
                    f.readline()
                    tried += 1
                s.sendall(b"QUIT\r\n")
                f.readline()

    run_parallel(worker, 6)
    return f"Tried {tried} passwords, none worked"


def web_flood(source: str, stop: threading.Event) -> str:
    """HTTP flood: many connections asking for pages as fast as the server can answer."""
    sent = 0

    def worker() -> None:
        nonlocal sent
        end = time.monotonic() + 6
        while time.monotonic() < end and not stop.is_set():
            with connect(source, WEB_PORT) as s:
                s.sendall(b"GET /?%d HTTP/1.1\r\nHost: lab.local\r\nUser-Agent: Mozilla/5.0 (Windows NT 6.1)\r\n"
                          b"Accept-Encoding: identity\r\nKeep-Alive: 110\r\nConnection: keep-alive\r\n\r\n" % random.getrandbits(40))
                read_reply(s)
                sent += 1

    run_parallel(worker, 30)
    return f"Sent {sent} requests in 6 seconds"


def slow_connections(source: str, stop: threading.Event) -> str:
    """Slowloris: open connections and never finish the request, so the server keeps waiting."""
    conns = []
    try:
        for _ in range(40):
            s = connect(source, WEB_PORT)
            s.sendall(b"GET /?%d HTTP/1.1\r\nHost: lab.local\r\nUser-Agent: Mozilla/4.0\r\nContent-Length: 42\r\n" % random.getrandbits(20))
            conns.append(s)
        for _ in range(3):
            if stop.wait(5):
                break
            for s in conns:
                s.sendall(b"X-a: b\r\n")                               # just enough to stay connected
    finally:
        for s in conns:
            s.close()
    return f"Held {len(conns)} connections open without finishing a request"


def run_parallel(worker: Callable[[], None], n: int) -> None:
    def guarded() -> None:
        try:
            worker()
        except OSError:                                                # the lab was stopped meanwhile
            pass
    threads = [threading.Thread(target=guarded, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


ATTACKS: dict[str, Callable[[str, threading.Event], str]] = {
    "port_scan": port_scan,
    "password_guessing": password_guessing,
    "web_flood": web_flood,
    "slow_connections": slow_connections,
}


# ---------------------------------------------------------------- the lab itself
class AttackLab:
    """Runs the victim, the ordinary users and the attacks, and checks every attack against the alerts.

    Because the lab starts the attacks, it knows the truth: which address attacked and when. An alert
    naming that address is a detection; an alert naming an ordinary user is a false alarm."""

    GRACE = 15.0            # seconds an attack may take to be noticed after it has finished

    def __init__(self) -> None:
        self.victim = Victim()
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._runs: list[dict] = []
        self.visits = self.false_alarms = 0

    def start(self) -> None:
        self.victim.start()
        for ip in USERS:
            threading.Thread(target=self._user, args=(ip,), daemon=True, name=f"user-{ip}").start()

    def stop(self) -> None:
        self._stop.set()
        self.victim.stop()

    def _user(self, ip: str) -> None:
        while not self._stop.wait(random.uniform(0.2, 1.5)):
            try:
                browse(ip)
                with self._lock:
                    self.visits += 1
            except OSError:                                            # flooded or stopped: try again later
                pass

    def launch(self, name: str) -> dict:
        """Start one attack in the background. KeyError: no such attack. RuntimeError: it is still running."""
        attack = ATTACKS[name]
        with self._lock:
            if self._stop.is_set():
                raise RuntimeError("the lab is stopping")
            if any(r["attack"] == name and r["ended"] is None for r in self._runs):
                raise RuntimeError("this attack is already running")
            # A new address every time, so an alert always belongs to exactly one run
            run = {"id": len(self._runs) + 1, "attack": name, "source": f"127.0.0.{61 + len(self._runs) % 190}",
                   "started": time.time(), "ended": None, "result": None, "detections": []}
            self._runs.append(run)
        threading.Thread(target=self._run, args=(attack, run), daemon=True, name=f"attack-{name}").start()
        return self._view(run)

    def _run(self, attack: Callable[[str, threading.Event], str], run: dict) -> None:
        try:
            result = attack(run["source"], self._stop)
        except OSError as exc:
            result = f"Broke off: {exc}"
        with self._lock:
            run["ended"], run["result"] = time.time(), result

    def observe(self, alert: dict) -> None:
        """Called for every alert of the session."""
        with self._lock:
            if alert["src_ip"] in USERS:
                self.false_alarms += 1
                return
            # newest first: addresses repeat after 190 runs
            run = next((r for r in reversed(self._runs) if r["source"] == alert["src_ip"]), None)
            if run is not None and len(run["detections"]) < 50:
                run["detections"].append({"alert_id": alert["id"], "label": alert["label"], "detector": alert["detector"],
                                          "after_s": round(time.time() - run["started"], 1)})

    def _view(self, run: dict) -> dict:
        if run["detections"]:
            state = "detected"
        elif self._stop.is_set():
            state = "missed" if run["ended"] else "stopped"
        elif run["ended"] is None or time.time() - run["ended"] < self.GRACE:
            state = "watching"
        else:
            state = "missed"
        return {**run, "detections": list(run["detections"]), "state": state}

    def state(self) -> dict:
        with self._lock:
            return {"victim": VICTIM, "users": len(USERS), "visits": self.visits, "false_alarms": self.false_alarms,
                    "runs": [self._view(r) for r in reversed(self._runs)]}
