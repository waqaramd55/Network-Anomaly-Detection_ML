<div align="center">

<img src="docs/images/logo.svg" width="72" alt="FlowSentinel logo">

# FlowSentinel

**Real-time network intrusion detection with machine learning**

![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![XGBoost](https://img.shields.io/badge/XGBoost-classifier-2456E6)
![PyTorch](https://img.shields.io/badge/PyTorch-autoencoder-EE4C2C?logo=pytorch&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![React 19](https://img.shields.io/badge/React_19-dashboard-20232A?logo=react&logoColor=61DAFB)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Results](#results) · [Attack lab](#attack-lab) · [API](#api) · [Full report (PDF)](reports/FlowSentinel_Project_Report.pdf)

</div>

![Overview page during an attack lab session, with attack traffic in pink](docs/images/overview.webp)

FlowSentinel captures packets from a network card, groups them into conversations and decides whether each
one is normal or an attack: DoS, DDoS, port scan, brute force, web attack or botnet. Every alert says which
detector raised it and why.

Many projects trained on CIC-IDS2017 stop at a high score on the dataset. This one runs on live packets, and
attacking it ourselves showed us two shortcuts the model had learned from the data. Both are described under
[What the scores hide](#what-the-scores-hide).

## Highlights

- **Three detectors and a trap.** XGBoost for known attacks, an autoencoder for unusual traffic, rules for
  attacks spread over many connections, and a honeypot in the attack lab.
- **99.35% of attack flows detected** at a 0.33% false-alarm rate, on 366,740 test flows kept out of training.
- **Alerts that explain themselves**, with SHAP values, the measured numbers and what to do next.
- **A safe attack lab** that launches five real attacks inside your own computer and times each detection.
- **Works right after cloning.** The trained models are in the repository; no dataset is needed to run it.

## Quick start

You need [Python 3.12+](https://www.python.org) and [Node.js 20+](https://nodejs.org). Live capture and the
attack lab also need [Npcap](https://npcap.com) on Windows. The demo recording works without it.

```powershell
git clone https://github.com/waqaramd55/Network-Anomaly-Detection_ML
cd Network-Anomaly-Detection_ML

python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt

npm.cmd --prefix frontend install
npm.cmd --prefix frontend run build

.venv\Scripts\python.exe -m backend
```

Open <http://127.0.0.1:8000>, choose **New analysis** and start the demo recording. It contains ordinary
traffic, a port scan and a SYN flood.

<details>
<summary><b>Linux and macOS</b></summary>

<br>

Use `.venv/bin/python` in place of `.venv\Scripts\python.exe`, and `npm` in place of `npm.cmd`. Live capture
needs libpcap and root rights:

```bash
sudo .venv/bin/python -m backend
```

Linux delivers every loopback packet to the capture twice, which distorts the attack lab: password guessing
goes undetected there. The demo and capture files are not affected.

</details>

<details>
<summary><b>Command line, tests and frontend development</b></summary>

<br>

```powershell
.venv\Scripts\python.exe -m engine interfaces                          # list network interfaces
.venv\Scripts\python.exe -m engine pcap capture.pcap                   # analyse a capture file
.venv\Scripts\python.exe -m engine live --iface "Wi-Fi" --seconds 60   # watch live traffic
.venv\Scripts\python.exe -m pytest -q                                  # tests (stop a running attack lab first)
npm.cmd --prefix frontend run dev                                      # hot reload on http://localhost:5173
```

Administrator rights are needed only if Npcap was installed with "Restrict access to Administrators only".
The dashboard says so if that is the case.

</details>

## How it works

The models are trained once, offline. The live side loads them and runs continuously.

```mermaid
flowchart TB
    subgraph ON["Online: detection"]
        P["Network card or capture file"] --> S["Sniffer (Scapy)<br/>headers only"]
        S --> F["Flow builder<br/>40 features per flow"]
        F --> H["Hybrid detector<br/>XGBoost + autoencoder"]
        F --> R["Cross-flow rules"]
        HP["Honeypot<br/>attack lab only"]
        H --> A["Alerts"]
        R --> A
        HP --> A
        A --> DB[("SQLite")]
        A --> API["FastAPI<br/>REST + WebSocket"]
        API --> UI["React dashboard"]
    end

    subgraph OFF["Offline: training"]
        D[("CIC-IDS2017<br/>2.8 million flows")] --> C["Clean and split<br/>notebooks 01, 02"]
        C --> T["Train and evaluate<br/>notebooks 03 to 07"]
        T --> M[("Saved models")]
    end

    M -. loaded at start .-> H

    classDef ml fill:#dbe6ff,stroke:#2456e6,color:#14213d
    classDef rule fill:#ffe0eb,stroke:#d6175c,color:#14213d
    class H,T,M ml
    class R,HP rule
```

A **flow** is every packet of one conversation, in both directions, that shares the same source IP,
destination IP, source port, destination port and protocol. It ends on RST, when both sides have sent FIN, or
on a timeout. Its features cover duration, packet sizes, rates and the gaps between packets.

### How a flow becomes an alert

```mermaid
flowchart TD
    F["Finished flow"] --> X{"XGBoost:<br/>known attack?"}
    X -- yes --> E{"Autoencoder:<br/>also unusual?"}
    E -- yes --> UP["Attack alert,<br/>severity one level up"]
    E -- no --> AL["Attack alert"]
    X -- no --> U{"Autoencoder error<br/>above threshold?"}
    U -- yes --> UN["Unknown anomaly,<br/>low or medium severity"]
    U -- no --> N["Normal"]

    F --> W["Count flows per host<br/>in a sliding window"]
    W --> L{"Over a<br/>rule's limit?"}
    L -- yes --> CA["Cross-flow alert"]
    L -- no --> K["Keep counting"]

    classDef alert fill:#ffe0eb,stroke:#d6175c,color:#14213d
    classDef ok fill:#dcf5e8,stroke:#1a7f4b,color:#14213d
    class UP,AL,UN,CA alert
    class N,K ok
```

An attack alert drops one level when XGBoost is less than 70% sure.

### Why rules as well as models

One failed login is normal. Seventy in a minute are not, but a model that sees one flow at a time cannot tell
the difference. The rules in [`engine/correlator.py`](engine/correlator.py) count across flows:

| Rule | Fires when one source... | Window |
|---|---|---|
| Port scan | probes 20 or more ports on one host | 10 s |
| Host sweep | probes 20 or more hosts on one port | 10 s |
| Password guessing | holds 20 or more short question-and-answer conversations with one service | 60 s |
| Request flood | makes 200 or more answered connections to one service | 10 s |
| Slow connections | holds 20 or more stalled connections to one service | 10 s |
| SYN flood | *(any number of sources)* leaves 200 or more half-open connections to one service | 10 s |

## Dashboard

| Alerts: the evidence behind each decision | Traffic: every conversation and its verdict |
|:---:|:---:|
| <img src="docs/images/alert-detail.webp" alt="Alert page showing how a DoS alert was decided and its SHAP values"> | <img src="docs/images/traffic.webp" alt="Traffic page with a packet timeline and the list of conversations"><br><br>**Model: measured results**<br><br><img src="docs/images/model-results.webp" alt="Model page with detection rates and the confusion matrix"> |

## Attack lab

The lab starts a small victim server and four ordinary users, then lets you launch real attacks against it.
Because the lab starts the attacks, it knows the truth and reports what was caught, how fast and by which
detector.

![Attack lab page with all five attacks detected](docs/images/attack-lab.webp)

| Attack | What it does | First caught by | After |
|---|---|---|---:|
| Port scan | Tries 200 ports | Cross-flow rule | at once |
| Password guessing | Tries 72 passwords | Cross-flow rule | 4.3 s |
| Web flood | 1,513 requests in 6 s | Autoencoder, then XGBoost | 0.8 s |
| Slow connections | Holds 40 requests unfinished | Cross-flow rule | 15.2 s |
| Botnet login | 12 factory-default Telnet logins, as Mirai did | Honeypot | at once |

<sub>One run, shown above: 49 ordinary visits, no false alarms. It was recorded on Linux with duplicate loopback
packets filtered out. Times vary between runs.</sub>

**The honeypot** is a pair of fake services, SSH on port 22 and Telnet on port 23, that no ordinary user
touches. Any connection is an alert, and the Telnet trap records every username and password tried. It
catches the botnet login that neither the models nor the rules notice, and it runs only inside the lab.

The rule limits were set by hand, partly after watching these attacks. The lab shows that the system works
end to end; it does not measure accuracy.

## Results

Measured on the CIC-IDS2017 test set: 366,740 flows, of which 63,704 are attacks.

| Deployed detector | Attacks detected | False alarms | Attacks missed |
|---|---:|---:|---:|
| XGBoost | 99.35% | 0.23% | 417 |
| Autoencoder | 3.77% | 0.11% | 61,300 |
| **Hybrid** | **99.35%** | **0.33%** | **416** |

The autoencoder adds almost nothing on known attacks. It is there for unknown ones. On 42 Heartbleed and
Infiltration flows kept out of training, XGBoost caught none and the autoencoder caught 16.7%. That is a small
sample, and unknown attacks remain the main weakness.

### What the scores hide

**The model recognised machines, not attacks.** With all 40 features the classifier leaned on the TCP window
size, which is set by the operating system and so identifies the lab computer that sent the flow. Removing it
cut the Bot F1 score from 0.83 to 0.41. We deployed the behaviour-only model: lower on paper, less tied to one
network.

| Model (validation set) | Features | Macro F1 | Detected | False alarms | Bot F1 |
|---|---:|---:|---:|---:|---:|
| Full | 40 | 0.973 | 99.95% | 0.06% | 0.830 |
| Without destination port | 39 | 0.968 | 99.91% | 0.10% | 0.808 |
| Without TCP window size | 38 | 0.903 | 99.74% | 0.33% | 0.412 |
| **Behaviour only (deployed)** | **37** | **0.922** | **99.41%** | **0.23%** | **0.558** |

**It also learned the size of a web page.** About 1 in 300 ordinary visits in the lab was called DoS or DDoS,
always when the page was about 11,600 bytes. In the dataset, 83% of DoS flows have a reply of that size,
against 0.02% of normal flows, because the same page was attacked every time.

<details>
<summary><b>Which features drive each class (SHAP)</b></summary>

<br>

![SHAP heatmap of the 15 most important features per class](reports/figures/06_shap_behaviour_heatmap.png)

</details>

<details>
<summary><b>Confusion matrix of the full 40-feature model</b></summary>

<br>

![Confusion matrix on the test set](reports/figures/05_confusion_matrix_test.png)

</details>

### Limitations

- It detects and reports; it does not block traffic.
- It reads packet headers and sizes only, so an attack hidden in packet content goes unseen.
- It sees traffic to and from the computer it runs on, not the whole network.
- Rule limits are fixed, so an attacker who knows them can stay just below.
- It was trained on one dataset from 2017 and tested live on one computer.

## API

The server listens on `127.0.0.1` only. Interactive documentation is at <http://127.0.0.1:8000/docs>.

```mermaid
sequenceDiagram
    participant U as Dashboard
    participant A as FastAPI
    participant E as Detection engine
    participant D as SQLite
    U->>A: POST /api/session/live
    A->>E: start capture
    U->>A: open WebSocket /ws
    loop while capturing
        E->>E: packets to flows to verdicts
        E->>D: store alert
        E-->>A: flow, alert and stats events
        A-->>U: live push
    end
    U->>A: PATCH /api/alerts/{id}
    A->>D: update status
```

<details>
<summary><b>Endpoints</b></summary>

<br>

| Method and path | Purpose |
|---|---|
| `GET /api/session`, `GET /api/sessions` | Current session, history |
| `POST /api/session/live`, `/lab`, `/pcap`, `/demo`, `/stop` | Start live capture, the attack lab, an uploaded capture or the demo; stop |
| `GET /api/attacks`, `POST /api/attacks/{name}` | Attacks launched and whether they were detected; launch one |
| `GET /api/stats` | Counters, timeline, top talkers, breakdown by label and severity |
| `GET /api/graph` | Who talks to whom, for the network map |
| `GET /api/flows`, `GET /api/flows/{id}` | Recent flows; one flow with its features |
| `GET /api/alerts`, `GET/PATCH /api/alerts/{id}` | Alerts and their triage status |
| `GET/PUT /api/settings`, `GET /api/model`, `GET /api/reports/{name}` | Model choice and threshold, training metrics |
| `GET /api/lab/classes`, `POST /api/lab/draw/{class}`, `/score` | Score real test flows and "what if" changes |
| `WS /ws` | Live `flow`, `alert`, `status` and `stats` events |

</details>

## Project structure

```text
engine/      sniffer, flow builder, detector, cross-flow rules, command line
backend/     FastAPI server, SQLite store, attack lab and honeypot
frontend/    React 19, TypeScript and Tailwind dashboard
models/      trained XGBoost and autoencoder models
notebooks/   exploration, preprocessing, training, evaluation, ablation
reports/     project report, metrics and figures
lab/         generator for the demo recording
tests/       automated tests (pytest)
```

## Dataset and retraining

You need the dataset only to rerun the notebooks or to use the **Try it** tab on the Model page.

1. Request access on the official [CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html).
2. Download `MachineLearningCSV.zip`.
3. Extract its 8 CSV files into `data/raw/MachineLearningCVE/`.
4. Run the notebooks in order, 01 to 07. Notebook 02 alone is enough for **Try it**.

Cleaning reduces 2,830,743 rows to 2,444,929, mostly by removing exact duplicates that would otherwise appear
in both training and test data. The split is 70 / 15 / 15.

> I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and
> Intrusion Traffic Characterization," *ICISSP*, 2018.

## Responsible use

All lab attacks stay on the loopback network inside your computer; the target address is fixed in
[`backend/attack_lab.py`](backend/attack_lab.py). Capture traffic only on networks you are allowed to monitor
and never scan or flood systems you do not own.

## Team

Waqar Ahmed, Abid Haider, Muhammad Hammad and Abdul Rehman

Computer Networks project, Department of Artificial Intelligence, National University of Technology.
Supervised by Ms. Samra Naseer,25th December 2026.
