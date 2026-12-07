"""
Feature specification: the single source of truth for the model's input features.

Both sides of the project import this file:
  - the training notebooks (offline), to pick these columns from CIC-IDS2017
  - the live feature extractor (online), to compute exactly these values from captured packets

If the two sides disagreed on even one definition or unit, the model would receive
numbers it was never trained on and its predictions would be meaningless
("training/serving skew"). Keeping one shared list prevents that.

Conventions (they follow CICFlowMeter, the tool that produced CIC-IDS2017):
  - A flow is bidirectional. "Forward" (fwd) is the direction of the flow's FIRST packet
    (client -> server); "backward" (bwd) is the reply direction.
  - Packet length = transport-layer PAYLOAD bytes (TCP/UDP data), not the full IP packet.
    A bare TCP SYN or ACK therefore has length 0.
  - Times are in MICROSECONDS (µs). IAT = inter-arrival time, the gap between two
    consecutive packets.
  - Rates (per second) use the flow duration converted to seconds.
"""

# name in CIC-IDS2017  ->  how to compute it from the packets of one flow
FEATURES: dict[str, str] = {
    # ---- Service / transport ----
    "Destination Port": "destination port of the first packet (identifies the service: 80 = HTTP, 22 = SSH, ...)",

    # ---- Volume ----
    "Flow Duration": "time of last packet - time of first packet (µs)",
    "Total Fwd Packets": "number of packets in the forward direction",
    "Total Backward Packets": "number of packets in the backward direction",
    "Total Length of Fwd Packets": "sum of payload bytes, forward",
    "Total Length of Bwd Packets": "sum of payload bytes, backward",

    # ---- Packet sizes, per direction ----
    "Fwd Packet Length Max": "largest forward payload (bytes)",
    "Fwd Packet Length Min": "smallest forward payload (bytes)",
    "Fwd Packet Length Mean": "mean forward payload (bytes)",
    "Fwd Packet Length Std": "standard deviation of forward payloads",
    "Bwd Packet Length Max": "largest backward payload (bytes); 0 if no backward packets",
    "Bwd Packet Length Min": "smallest backward payload (bytes); 0 if no backward packets",
    "Bwd Packet Length Mean": "mean backward payload (bytes)",
    "Bwd Packet Length Std": "standard deviation of backward payloads",

    # ---- Packet sizes, both directions ----
    "Min Packet Length": "smallest payload in the flow (bytes)",
    "Max Packet Length": "largest payload in the flow (bytes)",
    "Packet Length Mean": "mean payload over all packets (bytes)",
    "Packet Length Std": "standard deviation of payloads over all packets",

    # ---- Rates ----
    "Flow Bytes/s": "(fwd bytes + bwd bytes) / duration in seconds",
    "Flow Packets/s": "(fwd packets + bwd packets) / duration in seconds",
    "Fwd Packets/s": "forward packets / duration in seconds",
    "Bwd Packets/s": "backward packets / duration in seconds",
    "Down/Up Ratio": "integer part of (backward packets / forward packets)",

    # ---- Timing: inter-arrival times (µs) ----
    "Flow IAT Mean": "mean gap between consecutive packets (any direction)",
    "Flow IAT Std": "standard deviation of those gaps",
    "Flow IAT Max": "largest gap",
    "Flow IAT Min": "smallest gap",
    "Fwd IAT Total": "sum of gaps between consecutive forward packets",
    "Fwd IAT Mean": "mean gap between forward packets",
    "Fwd IAT Std": "standard deviation of forward gaps",
    "Fwd IAT Max": "largest forward gap",
    "Fwd IAT Min": "smallest forward gap",
    "Bwd IAT Total": "sum of gaps between consecutive backward packets",
    "Bwd IAT Mean": "mean gap between backward packets",
    "Bwd IAT Std": "standard deviation of backward gaps",
    "Bwd IAT Max": "largest backward gap",
    "Bwd IAT Min": "smallest backward gap",

    # ---- TCP behaviour ----
    "Init_Win_bytes_forward": "TCP window size of the first forward packet; -1 if not TCP",
    "Init_Win_bytes_backward": "TCP window size of the first backward packet; -1 if none / not TCP",
    "act_data_pkt_fwd": "number of forward packets carrying at least 1 byte of payload",
}

FEATURE_NAMES: list[str] = list(FEATURES)

# Features that describe the MACHINES of the 2017 test network rather than attack behaviour.
# SHAP (05_evaluate) showed the model leaning on them heavily ("shortcut learning"):
#   - Destination Port: identifies the service; "port 21 = brute force" flags every FTP login
#   - Init_Win_bytes_*: TCP initial window size, set by the operating system / TCP stack,
#     effectively a fingerprint of the attacker and victim computers
# 06_ablation measures what happens when the model is not allowed to use them.
ENVIRONMENT_SPECIFIC: list[str] = ["Destination Port", "Init_Win_bytes_forward", "Init_Win_bytes_backward"]
BEHAVIOUR_FEATURES: list[str] = [f for f in FEATURE_NAMES if f not in ENVIRONMENT_SPECIFIC]

# Columns of CIC-IDS2017 we deliberately do NOT use, and why (documented for the report).
EXCLUDED: dict[str, str] = {
    "Fwd PSH Flags / SYN Flag Count": "identical in all rows: mislabelled counters in CICFlowMeter",
    "Fwd URG Flags / CWE Flag Count": "identical in all rows: mislabelled counters",
    "FIN/RST/PSH/ACK/URG/ECE Flag Count": "flag counters of the same buggy tool; the live engine counts real TCP flags separately",
    "Bwd PSH/URG Flags, all *Bulk* columns": "always 0 (no information)",
    "Fwd Header Length.1": "exact copy of Fwd Header Length",
    "Fwd/Bwd Header Length, min_seg_size_forward": "contain impossible negative values; definition unclear",
    "Subflow * columns": "copies of totals or depend on an undocumented subflow timeout",
    "Avg Fwd/Bwd Segment Size": "duplicates of Fwd/Bwd Packet Length Mean",
    "Average Packet Size, Packet Length Variance": "redundant with Packet Length Mean / Std",
    "Active/Idle Mean/Std/Max/Min": "depend on an activity timeout that cannot be reproduced exactly",
}

# Original CIC-IDS2017 labels -> the attack families the model predicts.
LABEL_GROUPS: dict[str, str] = {
    "BENIGN": "Benign",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP - Patator": "BruteForce",
    "SSH - Patator": "BruteForce",
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    "Bot": "Bot",
    # Too few samples to learn (36 and 11 flows). Kept OUT of training and used later
    # as "never seen before" attacks to test the unsupervised anomaly detector.
    "Infiltration": "RARE_HOLDOUT",
    "Heartbleed": "RARE_HOLDOUT",
}

CLASSES: list[str] = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot"]
