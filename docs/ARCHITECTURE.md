# ProcessDNA — System Architecture, Flowcharts & Tech Stack

---

## 🏛️ 1. High-Level System Architecture

The following diagram illustrates the end-to-end data flow from low-level operating-system event observation to the user-facing SOC dashboard and automated active defense containment.

```mermaid
flowchart TD
    subgraph KernelSpace["Operating System / Kernel Space"]
        T1["eBPF Hook: sched_process_exec (Process Spawns)"]
        T2["eBPF Hook: sys_enter_openat (File Descriptors)"]
        T3["eBPF Hook: sys_enter_connect (Network Sockets)"]
        T4["eBPF Hook: sys_enter_setuid (Privilege Changes)"]
        RingBuf[("eBPF Ring Buffer / Perf Buffer")]
        T1 --> RingBuf
        T2 --> RingBuf
        T3 --> RingBuf
        T4 --> RingBuf
    end

    subgraph UserSpaceCollector["Userspace Telemetry Collector"]
        Poller["Asynchronous Event Ingestion Engine"]
        RingBuf --> Poller
    end

    subgraph DetectionEngine["ProcessDNA Behavioral & Ancestry Core"]
        DAG["Stateful Process Ancestry Graph (DAG)"]
        Baseline["Daemon Baseline Whitelists (nginx, postgres, gunicorn)"]
        Classifier["MITRE ATT&CK TTP Classifier (T1059, T1003, T1041)"]
        Scorer["Contextual Anomaly & Penalty Scorer (0 - 100)"]
        
        Poller --> DAG
        DAG --> Baseline
        Baseline --> Classifier
        Classifier --> Scorer
    end

    subgraph ActiveDefense["Active Defense & Containment Subsystem"]
        Threshold{"Risk Score >= 75%?"}
        Enforcer["Containment Hook: Kernel SIGSTOP / CGroup Isolation"]
        ForensicGen["Automated Incident Report Generator"]
        
        Scorer --> Threshold
        Threshold -- "YES (Compromised)" --> Enforcer
        Threshold -- "YES" --> ForensicGen
        Enforcer -.-> |"Halt Rogue Process in <3ms"| KernelSpace
    end

    subgraph PresentationLayer["Real-Time SOC Operations Center"]
        FastAPI["FastAPI Backend & Async WebSockets (/ws/telemetry)"]
        UI["Dark-Mode SOC Console (Vis-Network + Tailwind + Audio Alert)"]
        
        Scorer --> FastAPI
        Enforcer --> FastAPI
        ForensicGen --> FastAPI
        FastAPI --> UI
    end
```

---

## 🔄 2. Incident Detection & Containment Sequence Flow

This sequence diagram depicts what happens when an attacker exploits a remote code execution vulnerability on a web server:

```mermaid
sequenceDiagram
    autonumber
    actor Attacker as Adversary
    participant WebApp as Vulnerable Web App (PID 1024)
    participant Kernel as OS Kernel / eBPF Hooks
    participant Engine as ProcessDNA Behavioral Engine
    participant SOC as SOC Operations Dashboard

    Attacker->>WebApp: HTTP Exploit Payload (Remote Code Execution)
    WebApp->>Kernel: execve("/bin/sh") [Spawns Shell PID 2048]
    Kernel-->>Engine: Telemetry: [sched_process_exec] gunicorn -> sh
    Engine->>Engine: Anomaly detected! Daemon spawned shell (MITRE T1059.004)
    Engine->>SOC: Risk score jumps: 8% -> 45% (🟡 Suspicious)

    Attacker->>Kernel: openat("/etc/shadow") [Credential Theft Attempt]
    Kernel-->>Engine: Telemetry: [sys_enter_openat] PID 2060 -> /etc/shadow
    Engine->>Engine: Flagged: MITRE T1003.008 (Credential Access)
    Engine->>SOC: Risk score jumps: 45% -> 78% (🔴 Compromised)

    critical Automated Containment Triggered (<3ms)
        Engine->>Kernel: Issue SIGSTOP / Process Isolation on PID 2048
        Kernel-->>Attacker: Process Execution Frozen / Socket Dropped
        Engine->>SOC: Flash Alert: "PROCESS ISOLATED: PID 2048 halted in 2.8ms"
        SOC->>SOC: Node turns Purple (🟣 Contained) & Chime Sounds
    end

    Engine->>SOC: Generate Forensic Incident Report (IR-XXXXX)
```

---

## 🌳 3. Process Ancestry State Machine

Every process node in the Directed Acyclic Graph transitions through distinct operational states based on its cumulative behavioral penalties:

```mermaid
stateDiagram-v2
    [*] --> NORMAL: Process Initialized (Risk 0 - 25%)
    
    NORMAL --> SUSPICIOUS: Anomalous child or recon syscall (Risk 25 - 50%)
    NORMAL --> NORMAL: Routine authorized syscalls (read, write, poll)
    
    SUSPICIOUS --> HIGH_RISK: Unauthorized file access or abnormal network (Risk 50 - 75%)
    SUSPICIOUS --> NORMAL: Benign lifecycle completion
    
    HIGH_RISK --> COMPROMISED: Credential theft or active C2 exfil (Risk 75 - 100%)
    
    COMPROMISED --> CONTAINED: Automated Active Defense Hook (SIGSTOP in <3ms)
    HIGH_RISK --> CONTAINED: Manual Operator Override ("Isolate" Button)
    
    CONTAINED --> [*]: Process Terminated & Forensics Preserved
```

---

## 🛠️ 4. Technology Stack & Rationale

| Layer | Technology | Version | Rationale & Justification |
| :--- | :--- | :--- | :--- |
| **Backend Runtime** | **Python** | `3.10+` | Rapid asynchronous prototyping, cross-platform portability, native process management (`psutil`), and clean math/graph manipulation. |
| **API & WebSockets** | **FastAPI + Uvicorn** | `^0.110.0` | High-throughput asynchronous ASGI server with native WebSocket broadcasting support for low-latency telemetry streaming. |
| **Graph Modeling** | **NetworkX & Custom DAG** | `^3.2` | In-memory Directed Acyclic Graph structure allowing rapid child-parent traversals and risk weight propagation. |
| **Host OS Telemetry** | **psutil** | `^5.9.0` | Inspects real running host operating-system processes, memory maps, and executes local process termination/suspension. |
| **Data Validation** | **Pydantic v2** | `^2.6.0` | Strict, lightning-fast typing and serialization for syscall records, MITRE models, and graph payloads. |
| **Graph Canvas** | **Vis-Network** | `latest (CDN)` | Physics-based interactive force-directed graph rendering with hierarchical layout algorithms, animated nodes, and custom bounding boxes. |
| **Dashboard UI** | **Tailwind CSS + Lucide** | `latest (CDN)` | Modern, enterprise-grade dark-mode SOC interface with zero npm build step or bundler dependencies required. |
| **Audio Feedback** | **Web Audio API** | Native Browser | Synthesizes subtle high-tech alert chimes on automated containment without external audio assets. |

---

## 🧪 5. Automated Test Suite

ProcessDNA includes a unit and integration test suite covering behavioral rules, ancestry risk propagation, automated containment thresholds, and REST API endpoints.

### Run All Tests:
```bash
python -m unittest discover tests
```

### Test Coverage Highlights:
- **`tests/test_engine.py`**:
  - `test_baseline_initialization`: Verifies initial 4 system daemons and $<10\%$ risk score.
  - `test_rce_shell_spawn_detection`: Verifies MITRE `T1059.004` detection on shell spawn under web daemon.
  - `test_credential_theft_detection`: Verifies MITRE `T1003.008` detection on `/etc/shadow` access.
  - `test_parent_risk_propagation_and_auto_containment`: Verifies multi-hop risk propagation and sub-5ms containment triggering.
  - `test_forensic_report_generation`: Validates forensic incident JSON report structure.
  - `test_manual_isolate_process`: Tests operator override isolation.
- **`tests/test_api.py`**:
  - `test_get_dashboard_html`: Verifies dashboard HTML delivery.
  - `test_get_state_endpoint`: Verifies `/api/state` schema.
  - `test_reset_endpoint`: Verifies baseline reset.
  - `test_toggle_containment_endpoint`: Verifies defense toggle.
  - `test_contain_process_endpoint`: Verifies `/api/contain/{pid}`.
  - `test_forensics_report_endpoint`: Verifies `/api/forensics/report`.
