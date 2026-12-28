"""Proves that blocking works, on two made-up computers inside a private network namespace.

Run with: npm run test:firewall
Nothing here can reach the real network or the real firewall, and it needs no administrator rights.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time

HELPER = "/usr/local/sbin/cyberorbit-firewall"
US, OUTSIDE, OTHER = "1.2.3.1", "1.2.3.4", "1.2.3.5"
US6, OUTSIDE6 = "2600:1234::1", "2600:1234::4"


def sh(*command):
    subprocess.run(command, check=True, capture_output=True, text=True)


def serve(address):
    s = socket.create_server((address, 8080), family=socket.AF_INET6 if ":" in address else socket.AF_INET)
    def loop():
        while True:
            s.accept()[0].close()
    threading.Thread(target=loop, daemon=True).start()


def reach(address, source=None):
    try:
        socket.create_connection((address, 8080), timeout=1, source_address=(source, 0) if source else None).close()
        return True
    except OSError:
        return False


def outside_computer():
    """The other end of the cable: serves pages, and connects to us when asked."""
    print("started", flush=True)
    sys.stdin.readline()
    for a in (f"{OUTSIDE}/24", f"{OTHER}/24"):
        sh("ip", "addr", "add", a, "dev", "far")
    sh("ip", "-6", "addr", "add", f"{OUTSIDE6}/64", "dev", "far", "nodad")
    sh("ip", "link", "set", "far", "up")
    for a in (OUTSIDE, OTHER, OUTSIDE6):
        serve(a)
    print("ready", flush=True)
    for line in sys.stdin:
        print(reach(US, line.strip()), flush=True)


def helper(*args):
    done = subprocess.run([HELPER, *args], capture_output=True, text=True)
    return json.loads(done.stdout)


failed = 0


def check(name, ok):
    global failed
    failed += not ok
    print(("PASS: " if ok else "FAIL: ") + name, flush=True)


def main():
    if os.readlink("/proc/self/ns/net") == os.environ.get("REAL_NET"):
        sys.exit("Refusing to run in the real network.")
    if not os.path.exists(HELPER):
        sys.exit("The helper is not installed yet. Run server/firewall/setup.sh first.")
    far = subprocess.Popen(["unshare", "-n", sys.executable, "-I", __file__, "outside"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(line=""):
        far.stdin.write(line + "\n")
        far.stdin.flush()
        return far.stdout.readline().strip()

    try:
        far.stdout.readline()
        sh("ip", "link", "set", "lo", "up")
        sh("ip", "link", "add", "name", "near", "type", "veth", "peer", "name", "far", "netns", str(far.pid))
        sh("ip", "addr", "add", f"{US}/24", "dev", "near")
        sh("ip", "-6", "addr", "add", f"{US6}/64", "dev", "near", "nodad")
        sh("ip", "link", "set", "near", "up")
        assert ask() == "ready"
        serve(US)
        ready_by = time.time() + 8  # a new network needs a moment, IPv6 the longest
        while time.time() < ready_by and not (reach(OUTSIDE) and reach(OUTSIDE6) and ask(OUTSIDE) == "True"):
            time.sleep(0.1)

        check("before: both directions connect", reach(OUTSIDE) and reach(OUTSIDE6) and ask(OUTSIDE) == "True")

        bad = [["block", a, "60"] for a in ("192.168.1.10", "127.0.0.1", "10.0.0.1", "224.0.0.1", "0.0.0.0", "::1", "::ffff:1.2.3.4", "1.2.3.0/24", "1.2.3.4; flush ruleset", "example.com", "", US)]
        bad += [["block", OUTSIDE, t] for t in ("0", "-5", "999999999", "60s", "")]
        bad += [["block", OUTSIDE], ["flush"], [], ["list", "x"]]
        accepted = [a for a in bad if helper(*a)["ok"]]
        check(f"{len(bad)} unsafe requests are refused {accepted or ''}", not accepted and helper("list")["blocks"] == [])

        done = helper("block", OUTSIDE, "9")
        started = time.time()
        check(f"block is accepted {'' if done['ok'] else done}", done["ok"] and [b["address"] for b in done["blocks"]] == [OUTSIDE])
        check("blocked: we cannot reach it", not reach(OUTSIDE))
        check("blocked: it cannot reach us", ask(OUTSIDE) == "False")
        check("other addresses still work", reach(OTHER) and ask(OTHER) == "True")
        now = helper("list")["blocks"]
        check("dropped packets are counted", len(now) == 1 and now[0]["packets"] > 0)
        check("blocking twice is refused", not helper("block", OUTSIDE, "9")["ok"])
        time.sleep(max(0, started + 10.5 - time.time()))
        check("the block ends by itself", helper("list")["blocks"] == [] and reach(OUTSIDE) and ask(OUTSIDE) == "True")

        helper("block", OUTSIDE, "60")
        open_before = reach(OUTSIDE6)
        helper("block", OUTSIDE6, "60")
        check("IPv6 is blocked too", open_before and not reach(OUTSIDE6))
        helper("unblock", OUTSIDE)
        check("unblock frees one address only", reach(OUTSIDE) and not reach(OUTSIDE6))

        sh("/usr/sbin/nft", "add table inet someone_else")
        helper("clear")
        tables = subprocess.run(["/usr/sbin/nft", "list", "tables"], capture_output=True, text=True).stdout
        check("unblock all frees everything and leaves other rules alone", reach(OUTSIDE6) and "someone_else" in tables and "cyberorbit" not in tables)

        for i in range(50):
            helper("block", f"1.2.4.{i + 1}", "60")
        check("the 51st block is refused", len(helper("list")["blocks"]) == 50 and not helper("block", OUTSIDE, "60")["ok"])
    finally:
        far.kill()
    sys.exit(1 if failed else 0)


outside_computer() if sys.argv[1:] == ["outside"] else main()
