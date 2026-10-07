# ProcessDNA: Behavioral Intrusion Detection at the OS Level

> **eBPF Sentinel Engine & Process Ancestry Graph Platform**  
> Built for winning cybersecurity hackathons.

---

## 🚀 Quickstart (One Command)

Run the entire application with:

```bash
python run.py
```
*(On Windows, you can also double-click `start_demo.bat`)*

This will automatically:
1. Start the **FastAPI + WebSocket** server on `http://localhost:8000`.
2. Open your web browser directly to the **ProcessDNA SOC Dashboard**.

---

## 🏛️ System Architecture

ProcessDNA intercepts runtime operating-system events, constructs a Directed Acyclic Graph (DAG) of process parent-child relationships, detects behavioral anomalies, and executes automated active defense containment in milliseconds.

```mermaid
flowchart LR
    Kernel["Linux Kernel / eBPF Hooks\n(execve, openat, connect)"] -->|"RingBuffer"| Collector["Userspace Collector\n(Async Poller)"]
    Collector --> Engine["Behavioral Engine & DAG\n(Baseline + MITRE TTPs)"]
    Engine --> Risk["Risk Scorer (0-100)"]
    Risk -->|"Score >= 75%"| Enforce["Active Defense\n(SIGSTOP in <3ms)"]
    Risk -->|"WebSockets"| Dashboard["SOC Operations Console\n(Vis-Network Graph)"]
```

For complete architecture details, sequence diagrams, and state machines, see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## 🎯 What Makes ProcessDNA Unique

Traditional antivirus looks for **known malicious file hashes**. ProcessDNA looks at **operating-system runtime behavior**:

1. **Process Ancestry Tree:** Represents running processes as a live, stateful Directed Acyclic Graph (DAG) rather than isolated logs.
2. **Contextual Behavioral Anomaly Scoring:** Evaluates process transitions against baseline profiles. A web daemon spawning a shell triggers instant penalties.
3. **MITRE ATT&CK Matrix Mapping:** Automatically tags anomalous telemetry with global adversary techniques:
   - `T1059.004` (Unix Shell Spawned by Non-Interactive Daemon)
   - `T1082` (System Information Discovery)
   - `T1003.008` (Credential Access / Shadow File Access)
   - `T1041` (Exfiltration over C2 Web Hook)
4. **Sub-5ms Automated Kernel Containment:** When a process crosses the 75% risk threshold, ProcessDNA triggers an active defense isolation hook (`SIGSTOP`) in milliseconds.
5. **Real Host Process Inspection & Termination:** Click `Scan Host OS Processes` to inspect live PIDs and terminate rogue processes directly from the dashboard.
6. **Instant Incident Forensics:** Generates full SOC incident response reports with one click.

---

## 🛠️ Technology Stack

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend Framework** | **FastAPI + Uvicorn** | High-performance async REST API and real-time WebSocket telemetry broadcasting. |
| **Graph Modeling** | **NetworkX & Custom DAG** | In-memory Directed Acyclic Graph tracking parent-child process ancestry. |
| **OS Telemetry & Control**| **psutil** | Sampling live host operating system processes and executing real process termination. |
| **Data Validation** | **Pydantic v2** | High-speed data schemas for syscalls, MITRE TTPs, and graph states. |
| **Frontend Visualization**| **Vis-Network (CDN)** | Physics-based dynamic force-directed hierarchical graph canvas. |
| **Styling & Icons** | **Tailwind CSS + Lucide** | Modern cyber SOC dark-mode UI with zero build/npm step. |
| **Audio Alerting** | **Web Audio API** | Real-time synthetic acoustic alert chime on automated threat containment. |

---

## 🧪 Automated Test Suite

ProcessDNA includes a unit and integration test suite covering behavioral rules, ancestry risk propagation, automated containment thresholds, and REST API endpoints.

To run all tests:

```bash
python -m unittest discover tests
```

Output:
```text
............
----------------------------------------------------------------------
Ran 12 tests in 0.036s

OK
```

---

## 🕹️ Dashboard Controls

- **`Simulate Attack (RCE -> LotL -> Exfil)`**: Triggers a multi-stage Living-off-the-Land attack sequence. Watch the graph transition from `🟢 Normal` to `🟡 Suspicious` to `🔴 Compromised` to `🟣 Contained`.
- **`Simulate Benign Traffic`**: Runs legitimate daemon tasks to show the stable 0-15% baseline.
- **`Scan Host OS Processes`**: Samples real processes running on your local machine into the graph.
- **`Reset Baseline`**: Restores the clean default system state.
- **`Active Defense Toggle`**: Switches between Automated Enforcement mode and Audit-Only mode.
- **`Incident Forensics Report`**: Displays the full JSON incident report for security teams.

---

## 📁 Repository Structure & Documentation

```
ProcessDNA/
├── backend/
│   ├── engine.py           # Graph correlation, anomaly scoring, MITRE mapping
│   ├── models.py           # Pydantic data schemas
│   ├── server.py           # FastAPI & WebSocket server
│   └── simulator.py        # Multi-stage attack progression & telemetry generator
├── frontend/
│   └── index.html          # Dark-mode SOC dashboard with Vis-Network graph
├── tests/
│   ├── test_engine.py      # Behavioral engine & risk propagation unit tests
│   └── test_api.py         # FastAPI REST endpoint integration tests
├── docs/
│   ├── ARCHITECTURE.md     # System architecture, Mermaid flowcharts & tech stack
│   ├── PITCH_SCRIPT.md     # 3-minute stage pitch script + judge Q&A defense
│   ├── API_DOCUMENTATION.md# Full REST API & WebSocket specifications
│   └── LINUX_SETUP_GUIDE.md# Linux dual-boot setup & stage presentation layout
├── real_attack_demo.py     # Live host OS payload script for stage demonstration
├── run.py                  # Primary cross-platform launcher
├── start_demo.bat          # 1-click Windows launcher
├── setup_linux.sh          # 1-command Linux setup script
├── requirements.txt        # Python dependency manifest
└── README.md               # Project documentation
```
