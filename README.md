# Network Anomaly Detection Using Machine Learning

A real-time network intrusion detection system (NIDS). It captures live packets, groups them into
flows, and uses a hybrid machine-learning model to classify traffic as **normal** or **anomalous**
(DoS, DDoS, port scan, brute force, web attacks, botnet), with an explanation for every alert.

> Computer Networks project (PBL). Status: **complete** (report and viva notes: private Claude Doc).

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

- Packet capture (Npcap/libpcap, BPF filters)
- IP / TCP / UDP headers, TCP flags, three-way handshake and connection teardown
- Flows identified by the 5-tuple (src IP, dst IP, src port, dst port, protocol), NetFlow-style
- Traffic statistics: throughput, packet rates, inter-arrival times
- Attacks: port scanning, SYN flood, DoS/DDoS, brute force, web attacks, botnet login (Telnet)
- Deception: a honeypot of fake services that only an attacker would touch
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
| `lab/` | Generator for the synthetic demo capture |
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
.venv\Scripts\python.exe -m pytest -q                    # all tests (stop any running attack lab first)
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

Live capture and the attack lab need the Npcap driver. Administrator rights are needed only if Npcap was
installed with "Restrict access to Administrators only"; the dashboard says so if that is the case.

#### Attack lab

The **Attack lab** page launches real attacks (port scan, password guessing, web flood, slow connections,
and a Telnet botnet login with the factory-default passwords Mirai used) against a small victim server
while four ordinary users browse it, and reports whether each attack was detected, how fast and by which
detector. Everything runs on the loopback network (127.0.0.0/8) inside
this computer; the target address is fixed in `backend/attack_lab.py`.

What it showed: the per-flow models, which score 99.35% detection on the CIC-IDS2017 test set, called
almost all of this traffic normal (all password-guessing and slow connections, and about 99% of the flood).
A single login or page request *is* normal; the repetition is not. Cross-flow rules in
`engine/correlator.py` now count that repetition. Their limits were chosen by hand, partly after watching
these attacks, so the lab demonstrates the system and is not a measurement of its accuracy.

**Honeypot.** The victim also runs fake SSH (port 22) and Telnet (port 23) services that nothing links to
and the ordinary users never use, so anyone who connects is an attacker exploring the network. The alert
is raised the moment they connect, with no model and no threshold, and the trap keeps what they typed:
the SSH client's version line, every username and password tried on Telnet. Only data sent to the lab's
own fake server is kept; the packet capture still reads headers only. In the lab the botnet login is caught
by the trap alone: three connections with four logins each look normal to the models and stay below the
rules' limits. The trap is lab-only; opening fake services on a real network interface is not done.

It also exposed a shortcut in the training data. About 1 in 300 ordinary page visits was called DoS or
DDoS, always when the page happened to be about 11,600 bytes. In CIC-IDS2017, 83% of DoS flows and 64% of
DDoS flows have a reply of that size (11,570-11,690 bytes), against 0.02% of benign flows: the attacked web
page was always the same one, so the model partly learned the size of a page instead of the attack.

#### API overview

| Method & path | Purpose |
|---|---|
| `GET /api/session`, `GET /api/sessions` | current session status, history |
| `POST /api/session/live` · `/lab` · `/pcap` · `/demo` · `/stop` | start live capture, the attack lab, an uploaded capture or the synthetic demo; stop |
| `GET /api/attacks`, `POST /api/attacks/{name}` | attacks launched in the lab and whether they were detected; launch one |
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

All attack traffic used for testing stays on the loopback network inside this computer.
Do not run scans or floods against networks you do not own.
