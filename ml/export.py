"""Writes the Isolation Forest as JSON for the server, plus reference answers for its test."""
import json
import math
import random
from pathlib import Path

import numpy as np
import pandas as pd

from features import FEATURES, build_features

ROOT = Path(__file__).resolve().parent.parent


def average_path(n):
    """Average depth of an unsuccessful search among n points (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    return 1.0 if n == 2 else 2 * (math.log(n - 1) + np.euler_gamma) - 2 * (n - 1) / n


def export_tree(tree):
    depth = np.zeros(tree.node_count)
    feature, value, right = [], [], []
    for i in range(tree.node_count):
        left, r = tree.children_left[i], tree.children_right[i]
        if left < 0:  # leaf: its value is the path length
            feature.append(-1)
            value.append(round(depth[i] + average_path(tree.n_node_samples[i]), 6))
            right.append(0)
            continue
        assert left == i + 1
        depth[left] = depth[r] = depth[i] + 1
        feature.append(int(tree.feature[i]))
        value.append(float(tree.threshold[i]))
        right.append(int(r))
    return {"feature": feature, "value": value, "right": right}


def sample_flows():
    """Invented traffic: ordinary browsing, then a port sweep, then a flood."""
    rnd, rows = random.Random(3), []
    def add(t, src, dst, port, out, back, bout, bback, dur, proto="TCP", rst=False, fin=True):
        rows.append(dict(start=round(t, 3), duration=round(dur, 3), src=src, dst=dst, sport=40000, dport=port, proto=proto,
                         pkts_out=out, pkts_in=back, bytes_out=bout, bytes_in=bback, rst=rst, fin=fin))
    for i in range(300):
        n = rnd.randint(4, 40)
        add(1_800_000_000 + i * 2.1, f"192.168.1.{rnd.randint(10, 14)}", f"198.51.100.{rnd.randint(1, 60)}", rnd.choice([443, 443, 80, 53]),
            n, n + 3, n * 90, n * 900, rnd.random() * 20, rnd.choice(["TCP", "TCP", "UDP"]))
    for i in range(1200):
        add(1_800_000_700 + i * 0.02, "203.0.113.9", "192.168.1.10", 1 + i, 1, 1, 60, 60, 0.001, rst=True, fin=False)
    for i in range(4000):
        add(1_800_001_000 + i * 0.012, "203.0.113.50", "192.168.1.10", 80, 8, 6, 500, 11600, 1.5)
    return pd.DataFrame(rows).sort_values("start", kind="stable").reset_index(drop=True)


def export_forest(forest, level, usual, metrics):
    model = {
        "name": "Isolation Forest",
        "trainedOn": "CIC-IDS2017, normal traffic of Monday 3 July 2017",
        "features": FEATURES,
        "usual": usual,
        "threshold": level,
        "scale": average_path(forest.max_samples_),
        "test": metrics,
        "trees": [export_tree(t.tree_) for t in forest.estimators_],
    }
    path = ROOT / "server/models/behavior-model.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(model, separators=(",", ":")))

    flows = sample_flows()
    x = build_features(flows)
    scores = -forest.score_samples(x.to_numpy())
    pick = list(range(0, 300, 6)) + list(range(300, len(flows), 97)) + [len(flows) - 1]
    fixture = {
        "flows": flows.values.tolist(), "columns": list(flows.columns),
        "expected": [{"index": i, "features": x.iloc[i].tolist(), "score": float(scores[i])} for i in pick],
        "flagged": int((scores >= level).sum()),
    }
    path = ROOT / "scripts/fixtures/behavior-parity.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(fixture, separators=(",", ":")))
    print("exported", len(model["trees"]), "trees; sample flagged:", fixture["flagged"], "normal flagged:", int((scores[:300] >= level).sum()))
