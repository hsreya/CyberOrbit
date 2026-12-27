"""Converts one day of flow records to a labelled table. Usage: prepare.py monday|friday DATA_DIR FLOWS_JSON"""
import sys

import pandas as pd

from features import build_features, load_flows
from labels import label_friday, label_monday

day, data_dir, flows_path = sys.argv[1:4]
df = load_flows(flows_path)
features = build_features(df)
df["label"] = label_monday(df) if day == "monday" else label_friday(df)
pd.concat([df, features.add_prefix("f_")], axis=1).to_parquet(f"{data_dir}/{day}.parquet")

print(day, len(df), "flows", pd.to_datetime(df.start.min(), unit="s"), "to", pd.to_datetime(df.start.max(), unit="s"))
print(df.groupby("label").agg(flows=("start", "size"), first=("start", "min"), last=("start", "max"),
                              no_reply=("pkts_in", lambda s: (s == 0).mean()), ports=("dport", "nunique")).to_string())
print(df.reason.value_counts().to_dict(), df.state.value_counts().to_dict())
