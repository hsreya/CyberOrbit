# Behavior model

An Isolation Forest that marks finished connections as "unusual". It was trained on normal traffic only
and is separate from Suricata's signatures. "Unusual" does not mean "attack".

## Data

CIC-IDS2017 (University of New Brunswick), Monday (normal) and Friday (botnet, port scan, DDoS), converted
with this project's Suricata 8 settings. Labels use the corrected attack times of Liu, Engelen et al. (CNS 2022).
Connections those authors call "attempted", and others we could not label, are left out (3,484 on Friday).

## Test on Friday

Test set: 87,137 normal and 209,008 attack connections, not used for training.

| Model | Precision | Recall | F1 | False-positive rate | Port scan | DDoS | Botnet |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Isolation Forest with a reason (used)** | 99.99% | 99.65% | 99.82% | 0.017% | 99.9% | 100% | **0%** |
| Isolation Forest | 99.97% | 99.65% | 99.81% | 0.072% | 99.9% | 100% | 0% |
| Random Forest | 99.98% | 100% | 99.99% | 0.040% | 100% | 100% | 99.8% |
| XGBoost | 99.98% | 99.12% | 99.55% | 0.045% | 98.9% | 100% | 98.2% |
| Simple counting rule | 99.94% | 99.66% | 99.80% | 0.150% | 99.9% | 100% | 0% |

When an attack type was left out of training:

| Model | Port scan | DDoS | Botnet |
| :--- | ---: | ---: | ---: |
| Random Forest | 98.4% | 99.3% | 6.3% |
| XGBoost | 94.6% | 0.3% | 0% |

With slightly smaller trees Random Forest also fell to 0% on unseen DDoS. It flagged 4 of the 6 ordinary TCP
connections in our own network, so it was rejected.

## What an analyst would see

Both days replayed through the server code, at most one alert per source every five minutes:

| | Alerts | Involving the attacker |
| :--- | ---: | ---: |
| Monday (all normal) | 1 | 0 |
| Friday | 24 | 17 |

Without the "needs a reason" condition Monday raised 59 alerts.

## Limits

- **It does not detect the botnet.** Slow, quiet attacks look normal to it.
- The scores are optimistic. Several versions were compared on this same Friday test: the first Isolation Forest
  setup failed the false-alarm limit (0.22%), and one with log-scaled counts missed the DDoS. The alarm level uses
  some of Friday's normal traffic, and the "needs a reason" condition was added after seeing the replay.
- Precision per connection is flattered by the huge number of attack connections. The alert table is more realistic.
- It is only slightly better than a simple counting rule: about the same recall, fewer false alarms.
- The data is a 2017 lab network with one attacker address. Our own network had only 6 TCP connections to check against.
- Some alerts name the victim as the source, because Suricata sometimes sees a connection from its reply side.
- A connection is judged when it ends. The last ten minutes are kept in memory and are lost on a restart.

## Repeat it

    python -m venv C:\cyberorbit-data\ml\venv
    C:\cyberorbit-data\ml\venv\Scripts\pip install -r ml/requirements.txt
    python ml/prepare.py monday DATA_DIR FLOWS_JSON      (then friday)
    python ml/train.py DATA_DIR --export

`train.py` also needs `DATA_DIR/live.jsonl`: flow records from your own Suricata log. `--export` writes
`server/models/behavior-model.json` and the reference answers for `npm test`, but only if the model has
precision of at least 90%, recall of at least 80%, a false-positive rate of at most 0.1%, and flags none of your own
TCP connections.
