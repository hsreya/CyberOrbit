"""Turns Suricata flow records into model inputs.

Only fields the live sensor also produces are used. Addresses and port numbers are never
model inputs: in the training data one address launches most attacks, so a model would
memorise it. server/engines/behaviorFeatures.ts must compute exactly the same values.
"""
import json
import math
from collections import Counter, defaultdict, deque
from datetime import datetime

import pandas as pd

WINDOW_S = 60.0

FEATURES = [
    "log_pkts_out", "log_pkts_in", "log_bytes_out", "log_bytes_in", "log_duration",
    "mean_size_out", "mean_size_in", "is_tcp", "is_udp", "no_reply", "tcp_rst", "tcp_fin",
    "src_flows", "src_hosts", "src_ports", "src_no_reply_share",
    "pair_flows", "pair_ports", "dst_flows", "dst_sources",
]


def parse_time(text):
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def load_flows(path):
    rows = []
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            e = json.loads(line)
            if e.get("event_type") != "flow" or "src_ip" not in e:
                continue
            f, tcp = e["flow"], e.get("tcp") or {}
            start = parse_time(f["start"])
            rows.append((
                start, max(0.0, parse_time(f["end"]) - start), e["src_ip"], e["dest_ip"],
                e.get("src_port", 0), e.get("dest_port", 0), e["proto"],
                f["pkts_toserver"], f["pkts_toclient"], f["bytes_toserver"], f["bytes_toclient"],
                bool(tcp.get("rst")), bool(tcp.get("fin")), f.get("reason", ""), f.get("state", ""),
            ))
    df = pd.DataFrame(rows, columns=[
        "start", "duration", "src", "dst", "sport", "dport", "proto", "pkts_out", "pkts_in",
        "bytes_out", "bytes_in", "rst", "fin", "reason", "state",
    ])
    return df.sort_values("start", kind="stable").reset_index(drop=True)


class Window:
    """Connections that share a key and started within the last WINDOW_S seconds."""

    def __init__(self):
        self.items, self.a, self.b, self.silent = deque(), Counter(), Counter(), 0

    def add(self, t, a, b, silent):
        while self.items and self.items[0][0] <= t - WINDOW_S:
            _, oa, ob, os = self.items.popleft()
            for counter, key in ((self.a, oa), (self.b, ob)):
                counter[key] -= 1
                if not counter[key]:
                    del counter[key]
            self.silent -= os
        self.items.append((t, a, b, silent))
        self.a[a] += 1
        self.b[b] += 1
        self.silent += silent


def build_features(df):
    """df must be sorted by start time."""
    by_src, by_pair, by_dst = defaultdict(Window), defaultdict(Window), defaultdict(Window)
    log = math.log1p
    out = []
    for r in df.itertuples(index=False):
        silent = int(r.pkts_in == 0)
        s, p, d = by_src[r.src], by_pair[(r.src, r.dst)], by_dst[r.dst]
        s.add(r.start, r.dst, r.dport, silent)
        p.add(r.start, r.dport, 0, silent)
        d.add(r.start, r.src, 0, silent)
        out.append((
            log(r.pkts_out), log(r.pkts_in), log(r.bytes_out), log(r.bytes_in), log(r.duration),
            r.bytes_out / max(1, r.pkts_out), r.bytes_in / max(1, r.pkts_in),
            int(r.proto == "TCP"), int(r.proto == "UDP"), silent, int(r.rst), int(r.fin),
            len(s.items), len(s.a), len(s.b), s.silent / len(s.items),
            len(p.items), len(p.a), len(d.items), len(d.a),
        ))
    return pd.DataFrame(out, columns=FEATURES, dtype="float32")
