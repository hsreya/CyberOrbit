"""Two fake services for the CyberOrbit honeypot: a remote login (Telnet) and a web admin page.

Nobody has a reason to use them, so every visit is worth a look. Started only by server/engines/honeypot.ts,
inside a sandbox without files, settings or rights. It prints one JSON line per finding.

Safety rules:
- Every login fails. Nothing a visitor sends is run, stored or printed. Only the fact that they tried is.
- It never connects to anything by itself.
- It ends as soon as its input closes, so it cannot outlive the CyberOrbit server.
"""
import asyncio
import fcntl
import ipaddress
import json
import os
import resource
import socket
import struct
import sys
import time
from collections import OrderedDict

DECOYS = {"telnet": 2323, "web": 8080}
MAX_OPEN = 50
MAX_OPEN_PER_VISITOR = 10
MAX_SECONDS = 60  # a visit is cut off after this time
MAX_LINE = 256
MAX_HEAD = 8192
MAX_BODY = 4096
TRIES_PER_VISIT = 3
GUESSING = 5  # failed logins that count as password guessing
QUIET_SECONDS = 600  # the same finding about the same visitor is reported once in this time
MAX_REMEMBERED = 1000

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Sign in</title><style>
body{font:16px sans-serif;background:#e9edf0;display:grid;place-items:center;height:90vh}
form{background:#fff;padding:32px;border-radius:6px;width:260px}
input,button{display:block;width:100%%;box-sizing:border-box;margin:6px 0 16px;padding:8px}
</style></head><body><form method="post" action="/login"><h1>Device Manager</h1>%s
<label>User name<input name="user" autocomplete="off"></label>
<label>Password<input name="password" type="password" autocomplete="off"></label>
<button>Sign in</button></form></body></html>"""

seen = OrderedDict()  # (kind, decoy, address) -> [first time, number of tries]
open_visits = {}
visits = 0


def say(**line):
    sys.stdout.write(json.dumps(line) + "\n")
    sys.stdout.flush()


def note(kind, decoy, address, needed=1):
    """Reports a finding the moment it happens for the `needed`-th time, then stays quiet for a while."""
    key = (kind, decoy, address)
    now = time.monotonic()
    entry = seen.get(key)
    if entry is None or now - entry[0] > QUIET_SECONDS:
        seen.pop(key, None)
        entry = seen[key] = [now, 0]
        if len(seen) > MAX_REMEMBERED:
            seen.popitem(last=False)
    entry[1] += 1
    if entry[1] == needed:
        say(type="finding", kind=kind, decoy=decoy, address=address)


def failed_login(decoy, address):
    note("login", decoy, address)
    note("guessing", decoy, address, GUESSING)


class LineReader:
    """Reads what a Telnet user types, without the protocol's own control codes."""

    def __init__(self, reader):
        self.reader = reader
        self.after_return = False

    async def byte(self):
        while True:
            c = await self.reader.readexactly(1)
            if c != b"\xff":
                return c
            command = (await self.reader.readexactly(1))[0]
            if 251 <= command <= 254:
                await self.reader.readexactly(1)
            elif command == 250:  # a longer option, up to its end mark
                last = b""
                for _ in range(MAX_LINE):
                    c = await self.reader.readexactly(1)
                    if last == b"\xff" and c == b"\xf0":
                        break
                    last = c
                else:
                    raise ValueError("option too long")

    async def line(self):
        text = b""
        while len(text) < MAX_LINE:
            c = await self.byte()
            if self.after_return and c in b"\n\0":
                self.after_return = False
                continue
            self.after_return = c == b"\r"
            if c in b"\r\n":
                return text.strip()
            text += c
        raise ValueError("line too long")


async def telnet(reader, writer, address):
    lines = LineReader(reader)
    writer.write(b"\r\nserver01\r\n")
    for _ in range(TRIES_PER_VISIT):
        name = b""
        while not name:
            writer.write(b"\r\nserver01 login: ")
            await writer.drain()
            name = await lines.line()
        if b" HTTP/" in name:  # a browser or scanner on the wrong port, not somebody logging in
            return
        writer.write(b"\xff\xfb\x01Password: ")  # asks the visitor's program not to show the password
        await writer.drain()
        await lines.line()
        failed_login("telnet", address)
        await asyncio.sleep(1)
        writer.write(b"\xff\xfc\x01\r\nLogin incorrect\r\n")
    await writer.drain()


async def web(reader, writer, address):
    head = await reader.readuntil(b"\r\n\r\n")
    first, *rest = head.decode("latin-1").split("\r\n")
    method, path, _ = (first.split(" ") + ["", "", ""])[:3]
    path = path.split("?")[0]
    message = ""
    if method == "POST" and path == "/login":
        length = next((v for k, _, v in (h.partition(":") for h in rest) if k.strip().lower() == "content-length"), "0").strip()
        if not (length.isascii() and length.isdigit() and int(length[:9]) <= MAX_BODY):
            return
        await reader.readexactly(int(length))  # read so that the answer arrives, then thrown away
        failed_login("web", address)
        await asyncio.sleep(1)
        message = "<p>Wrong user name or password.</p>"
    found = path in ("/", "/login")
    body = (PAGE % message if found else "Not found").encode()
    writer.write(
        (
            f"HTTP/1.1 {'200 OK' if found else '404 Not Found'}\r\nContent-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nCache-Control: no-store\r\n"
            "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        + (b"" if method == "HEAD" else body)
    )
    await writer.drain()


def visitor_handler(decoy, serve):
    async def handle(reader, writer):
        global visits
        address = writer.get_extra_info("peername")[0]
        visits += 1
        note("visit", decoy, address)
        mine = open_visits.get(address, 0)
        if mine >= MAX_OPEN_PER_VISITOR or sum(open_visits.values()) >= MAX_OPEN:
            writer.transport.abort()
            return
        open_visits[address] = mine + 1
        try:
            await asyncio.wait_for(serve(reader, writer, address), MAX_SECONDS)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError, OSError):
            pass
        finally:
            open_visits[address] -= 1
            if not open_visits[address]:
                del open_visits[address]
            writer.close()

    return handle


def own_address():
    """The address of Ubuntu's private network card, so the decoys are never opened anywhere else."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        packed = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", b"eth0"))
    address = socket.inet_ntoa(packed[20:24])
    if not ipaddress.ip_address(address).is_private:
        raise RuntimeError("Ubuntu has a public address, so the decoys were not opened.")
    return address


def check_sandbox():
    visible = [p for p in ("/mnt", "/home", "/etc", "/root", "/run", "/var", "/init") if os.path.exists(p)]
    with open("/proc/self/status") as f:
        status = dict(line.split(":", 1) for line in f if ":" in line)
    if visible or os.environ.get("PATH") or status["NoNewPrivs"].strip() != "1" or int(status["CapEff"], 16):
        raise RuntimeError("The decoys are not isolated, so they were not opened.")


async def main():
    check_sandbox()
    for limit, value in ((resource.RLIMIT_NPROC, 0), (resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_CORE, 0),
                         (resource.RLIMIT_NOFILE, 200), (resource.RLIMIT_AS, 512 * 1024 * 1024)):
        resource.setrlimit(limit, (value, value))

    address = own_address()
    for decoy, serve in (("telnet", telnet), ("web", web)):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((address, DECOYS[decoy]))
        except OSError:
            raise RuntimeError(f"Port {DECOYS[decoy]} in Ubuntu is already in use.") from None
        await asyncio.start_server(visitor_handler(decoy, serve), sock=s, limit=MAX_HEAD)

    ended = asyncio.Event()
    asyncio.get_running_loop().add_reader(0, lambda: os.read(0, 1024) or ended.set())
    say(type="ready", address=address, ports=DECOYS)
    told = 0
    while not ended.is_set():
        try:
            await asyncio.wait_for(ended.wait(), 1)
        except asyncio.TimeoutError:
            pass
        if visits != told:
            told = visits
            say(type="visits", total=visits)


try:
    asyncio.run(main())
except (RuntimeError, OSError) as problem:
    say(type="error", message=str(problem))
    sys.exit(1)
os._exit(0)  # open visits are dropped at once
