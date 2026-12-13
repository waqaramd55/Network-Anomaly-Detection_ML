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

### Running

```powershell
.venv\Scripts\python.exe -m pytest -q                    # all tests
.venv\Scripts\python.exe -m engine pcap capture.pcap     # analyse a capture from the command line
.venv\Scripts\python.exe -m backend                      # API on http://127.0.0.1:8000 (docs at /docs)
```

Dashboard (React + TypeScript + Tailwind, in `frontend/`):

```powershell
cd frontend
npm install          # once
npm run build        # then open http://127.0.0.1:8000 (served by the backend)
npm run dev          # or: development server with hot reload on http://localhost:5173
```

Live capture (CLI `engine live` or the dashboard) needs a terminal opened with **Run as administrator**.

#### API overview

| Method & path | Purpose |
|---|---|
| `GET /api/session`, `GET /api/sessions` | current session status, history |
| `POST /api/session/live` · `/pcap` · `/demo` · `/stop` | start live capture, upload a capture, run the synthetic demo, stop |
| `GET /api/stats` | counters, traffic timeline, top talkers, label and severity breakdown |
| `GET /api/graph` | who talks to whom, for the network map |
| `GET /api/flows`, `GET /api/flows/{id}` | recent flows (filterable), one flow with its 40 features |
| `GET /api/alerts`, `GET/PATCH /api/alerts/{id}` | alerts (stored in SQLite), triage status |
| `GET/PUT /api/settings`, `GET /api/model`, `GET /api/reports/{name}` | model and threshold, training metrics |
| `GET /api/lab/classes`, `POST /api/lab/draw/{class}` · `/score` | test bench: score real test flows, and "what if" changes |
| `WS /ws` | live push of `flow`, `alert`, `status` and `stats` events |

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
