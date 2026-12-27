"""Trains and tests three detectors. Usage: train.py DATA_DIR [--export]

--export writes the Isolation Forest for the server, but only if it meets the acceptance rule.

Friday is split by time, never at random: neighbouring flows are near copies, and a random
split would let a model see almost the same flow in training and in the test.
"""
import json
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from xgboost import XGBClassifier

from features import FEATURES, build_features, load_flows

data = sys.argv[1]
SEED, JOBS, MAX_FPR = 7, 5, 0.0005
ATTACKS = ["portscan", "ddos", "botnet"]
COLS = ["f_" + f for f in FEATURES]

mon = pd.read_parquet(f"{data}/monday.parquet").query("label == 'benign'").reset_index(drop=True)
fri = pd.read_parquet(f"{data}/friday.parquet").query("label != 'unclear'").reset_index(drop=True)

# Monday: first three quarters train, last quarter sets thresholds.
mon["part"] = np.where(mon.start < mon.start.min() + 0.75 * np.ptp(mon.start), "train", "val")
# Friday normal traffic: ten-minute blocks in turn. The first minute of a block is dropped,
# because its 60-second counts reach back into the previous block.
offset = fri.start - fri.start.min()
fri["part"] = np.array(["train", "val", "test"])[(offset // 600).astype(int) % 3]
fri.loc[offset % 600 < 60, "part"] = "skip"
# Attacks: first 40% of their time trains, 10% sets thresholds, the later half is the test.
for a in ATTACKS:
    m = fri.label == a
    p = (fri.start[m] - fri.start[m].min()) / np.ptp(fri.start[m])
    fri.loc[m, "part"] = np.select([p < 0.4, p < 0.5], ["train", "val"], "test")
both = pd.concat([mon, fri], ignore_index=True)
both["day"] = np.r_[np.zeros(len(mon)), np.ones(len(fri))]
y = (both.label != "benign").to_numpy()
X = both[COLS].to_numpy()
part = both.part.to_numpy()

def make(name):
    if name == "RandomForest":
        return RandomForestClassifier(n_estimators=100, min_samples_leaf=5, max_samples=0.4, class_weight="balanced_subsample", n_jobs=JOBS, random_state=SEED)
    return XGBClassifier(n_estimators=120, max_depth=5, learning_rate=0.15, subsample=0.8, colsample_bytree=0.8,
                         min_child_weight=5, tree_method="hist", n_jobs=JOBS, random_state=SEED)

def threshold(scores, max_fpr):
    """Lowest alarm level that keeps false alarms on normal validation traffic under max_fpr."""
    return float(np.nextafter(np.quantile(scores, 1 - max_fpr, method="higher"), np.inf))

def report(scores, level, test):
    hit, truth = scores[test] >= level, y[test]
    tp, fp, fn = (hit & truth).sum(), (hit & ~truth).sum(), (~hit & truth).sum()
    prec, rec = tp / max(1, tp + fp), tp / max(1, tp + fn)
    t = both[test]
    minutes = t.assign(hit=hit, minute=t.start // 60).groupby(["label", "src", "minute"]).hit.any()
    return {
        "precision": prec, "recall": rec, "f1": 2 * prec * rec / max(1e-9, prec + rec), "fpr": fp / (~truth).sum(),
        "false_alarms": int(fp), "normal_flows": int((~truth).sum()),
        "recall_by_attack": {a: float(hit[(t.label == a).to_numpy()].mean()) for a in ATTACKS if (t.label == a).any()},
        "attack_minutes_caught": {a: f"{int(minutes[a].sum())}/{len(minutes[a])}" for a in ATTACKS if a in minutes.index.get_level_values(0)},
        "false_alarm_host_minutes": f"{int(minutes['benign'].sum())}/{len(minutes['benign'])}",
    }

test = part == "test"
normal_val = (part == "val") & ~y
train = part == "train"
live = load_flows(f"{data}/live.jsonl")
X_live = build_features(live).to_numpy()
live_tcp = (live.proto == "TCP").to_numpy()
results = {}


def add(name, scores, live_scores, level=None):
    level = level or threshold(scores[normal_val], MAX_FPR)
    flagged = live_scores >= level
    results[name] = report(scores, level, test) | {
        "own_network_tcp_flagged": f"{int(flagged[live_tcp].sum())}/{int(live_tcp.sum())}",
        "own_network_other_flagged": f"{int(flagged[~live_tcp].sum())}/{int((~live_tcp).sum())}",
    }


# Yardstick: how far any 60-second count exceeds the highest seen in normal training traffic.
counts = [FEATURES.index(f) for f in ["src_flows", "src_hosts", "src_ports", "pair_flows", "pair_ports", "dst_flows", "dst_sources"]]
normal_train = train & ~y & (both.day == 0).to_numpy()
highest = X[normal_train][:, counts].max(0)
add("Simple counting rule", (X[:, counts] / highest).max(1), (X_live[:, counts] / highest).max(1))

# Learns normal Monday traffic only. It never sees an attack label.
iso = IsolationForest(n_estimators=100, max_samples=2048, n_jobs=JOBS, random_state=SEED).fit(X[normal_train])
iso_scores = -iso.score_samples(X)
live_scores = -iso.score_samples(X_live)
add("IsolationForest", iso_scores, live_scores)
# What the server uses: the same score, but only when a count is also above normal, so that every
# alert has a reason to show. Added after a replay raised many alerts that nobody could explain.
usual = np.quantile(X[normal_train][:, counts], 0.999, axis=0)
iso_level = threshold(iso_scores[normal_val], MAX_FPR)
explained = lambda x, s: np.where((x[:, counts] > usual).any(1), s, 0)
add("IsolationForest with a reason", explained(X, iso_scores), explained(X_live, live_scores), iso_level)

for name in ["RandomForest", "XGBoost"]:
    model = make(name).fit(X[train], y[train])
    add(name, model.predict_proba(X)[:, 1], model.predict_proba(X_live)[:, 1])
    # The harder question: is an attack caught when its type was left out of training?
    unseen = results[name]["unseen_attack_recall"] = {}
    for a in ATTACKS:
        held = (both.label == a).to_numpy()
        s = make(name).fit(X[train & ~held], y[train & ~held]).predict_proba(X)[:, 1]
        unseen[a] = float((s[held] >= threshold(s[normal_val], MAX_FPR)).mean())

rounded = json.loads(json.dumps(results), parse_float=lambda v: round(float(v), 5))
print(json.dumps(rounded, indent=1))
json.dump(rounded, open(f"{data}/results.json", "w"), indent=1)

if "--export" in sys.argv:
    from export import export_forest

    r = rounded["IsolationForest with a reason"]
    # Fixed before any result was seen.
    if not (r["precision"] >= 0.9 and r["recall"] >= 0.8 and r["fpr"] <= 0.001 and r["own_network_tcp_flagged"].startswith("0/")):
        sys.exit("Not exported: the model does not meet the acceptance rule.")
    export_forest(iso, iso_level, {FEATURES[i]: float(u) for i, u in zip(counts, usual)}, r)
