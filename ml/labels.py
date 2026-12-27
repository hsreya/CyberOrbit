"""Attack labels for Friday 7 July 2017 of CIC-IDS2017.

Times are the corrected ones published by Liu et al. (CNS 2022):
https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html
"""
import numpy as np

ATTACKER_NAT, ATTACKER, WEB = "172.16.0.1", "205.174.165.73", "192.168.10.50"
BOTS = ["192.168.10.15", "192.168.10.9", "192.168.10.14", "192.168.10.5", "192.168.10.8"]


def label_friday(df):
    t = df.start
    inside = lambda a, b: (t >= a - 0.001) & (t <= b + 0.001)
    label = np.full(len(df), "benign", dtype=object)

    from_nat = (df.src == ATTACKER_NAT) & (df.dst == WEB)
    # No payload from the attacker. These Windows hosts send a 66-byte SYN, then empty segments
    # padded to 60 bytes, so anything larger carried data (the DDoS requests hold only 20 bytes).
    empty = df.bytes_out <= 66 + 60 * (df.pkts_out - 1)

    # Anything else touching the attacker is neither clearly an attack nor normal use.
    label[df.src.isin([ATTACKER_NAT, ATTACKER]) | df.dst.isin([ATTACKER_NAT, ATTACKER])] = "unclear"
    label[from_nat & (inside(1499446532.117090, 1499447948.582083) | inside(1499449905.450532, 1499451841.699238))] = "portscan"
    ddos = from_nat & inside(1499453791.796937, 1499454972.216560)
    label[ddos & ~empty] = "ddos"
    label[ddos & empty] = "unclear"
    bot = df.src.isin(BOTS) & (df.dst == ATTACKER) & inside(1499432653.990571, 1499436122.903736)
    label[bot & ~empty] = "botnet"
    label[bot & empty] = "unclear"
    return label


def label_monday(df):
    label = np.full(len(df), "benign", dtype=object)
    label[(df.src == ATTACKER_NAT) | (df.dst == ATTACKER_NAT)] = "unclear"
    return label
