# Network Anomaly Detection Using Machine Learning

A real-time network intrusion detection system (NIDS). It captures live packets, groups them into
flows, and uses a hybrid machine-learning model to classify traffic as **normal** or **anomalous**
(DoS, DDoS, port scan, brute force, web attacks, botnet), with an explanation for every alert.

> Computer Networks project (PBL). Status: **in development**.

## How it works

```
 OFFLINE (training)                          ONLINE (detection)
 ------------------                          ------------------
 CIC-IDS2017 dataset                         Network card (Npcap)
        |                                           |
 Clean + select features                     Packet sniffer (Scapy)
        |                                           |
 Train hybrid model  ----- models/ ------>   Flow builder (5-tuple)
  - XGBoost (known attacks)                         |
  - Autoencoder (unknown anomalies)          Feature extractor
        |                                           |
 Evaluate + explain (SHAP)                   Hybrid detector -> alerts
                                                    |
                                             FastAPI (REST + WebSocket)
                                                    |
                                             React dashboard
```

## Networking concepts covered

- Packet capture (Npcap/libpcap, promiscuous mode, BPF filters)
- IP / TCP / UDP headers, TCP flags, three-way handshake and connection teardown
- Flows identified by the 5-tuple (src IP, dst IP, src port, dst port, protocol), NetFlow-style
- Traffic statistics: throughput, packet rates, inter-arrival times
- Attacks: port scanning, SYN flood, DoS/DDoS, brute force, web attacks
- IDS vs IPS, client-server communication over HTTP and WebSockets

## Project structure

| Folder | Contents |
|---|---|
| `data/raw/` | Original dataset CSVs (not in git, see below) |
| `data/processed/` | Cleaned dataset (generated) |
| `notebooks/` | Exploration, preprocessing, training, evaluation |
| `models/` | Trained models (generated) |
| `engine/` | Live detection: sniffer, flow builder, feature extractor, detector |
| `backend/` | FastAPI server |
| `frontend/` | React dashboard |
| `lab/` | Attack-lab scripts and captured traffic |
| `tests/` | Automated tests |
| `reports/`, `docs/` | Figures and project report |

## Setup

Requirements: Python 3.12+, [Npcap](https://npcap.com) (Windows, for live capture), Node.js 20+ (frontend).

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Dataset

This project uses **CIC-IDS2017** from the Canadian Institute for Cybersecurity, University of New
Brunswick. The dataset is not included in this repository (size and license).

1. Request access on the official CIC-IDS2017 page (unb.ca/cic/datasets/ids-2017.html).
2. Download `MachineLearningCSV.zip`.
3. Extract the 8 CSV files into `data/raw/MachineLearningCVE/`.

> Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion
> Detection Dataset and Intrusion Traffic Characterization.* ICISSP.

## Safety

All attack traffic used for testing is generated only inside an isolated, host-only virtual network.
Do not run scans or floods against networks you do not own.
