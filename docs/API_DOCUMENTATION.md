# ProcessDNA — Complete API & Extension Documentation

This document covers the **REST API endpoints**, the **WebSocket telemetry protocol**, and a **developer guide** for making changes, tuning detection rules, and adding custom attack scenarios in Linux.

---

## 🌐 1. REST API Reference

Base URL: `http://localhost:8000`

### 1.1 `GET /api/state`
Returns the active state of the process ancestry graph, active risk score, and threat statistics.

**Response `200 OK` (JSON):**
```json
{
  "nodes": [
    {
      "id": "1024",
      "pid": 1024,
      "ppid": 1,
      "comm": "gunicorn",
      "cmdline": "gunicorn --workers 4 app:wsgi",
      "user": "www-data",
      "risk_score": 8.0,
      "status": "NORMAL",
      "mitre_tags": [],
      "syscall_count": 0,
      "recent_events": [],
      "anomaly_reasons": [],
      "isolated": false
    }
  ],
  "edges": [
    {
      "source": "1",
      "target": "1024",
      "relation": "spawns",
      "weight": 1.0
    }
  ],
  "system_risk_score": 8.0,
  "active_threats": 0,
  "contained_threats": 0,
  "auto_containment_active": true,
  "containment_latency_ms": null
}
```

---

### 1.2 `POST /api/simulate/attack`
Triggers the multi-stage Remote Code Execution (RCE) and Living-off-the-Land (LotL) attack scenario. Asynchronous execution streams events to connected WebSockets with cinematic delays (1.4s between steps).

**Response `200 OK` (JSON):**
```json
{
  "status": "started",
  "scenario": "Remote Code Execution & Credential Exfiltration"
}
```

---

### 1.3 `POST /api/simulate/benign`
Executes authorized background operations (Nginx config reloads, PostgreSQL reads, cache file updates) to demonstrate stable, low-risk baselines.

**Response `200 OK` (JSON):**
```json
{
  "status": "started",
  "scenario": "Benign System Workload"
}
```

---

### 1.4 `POST /api/simulate/live`
Samples up to 12 active host operating-system processes using `psutil` and links them into the process ancestry graph.

**Response `200 OK` (JSON):**
```json
{
  "status": "loaded",
  "scenario": "Live Host Operating System Processes"
}
```

---

### 1.5 `POST /api/reset`
Halts all running simulations, resets the process tree to default clean daemons (`systemd`, `nginx`, `gunicorn`, `postgres`), and broadcasts a graph reset.

**Response `200 OK` (JSON):**
```json
{
  "status": "reset",
  "graph_state": { ... }
}
```

---

### 1.6 `POST /api/toggle-containment`
Toggles active defense between **ARMED** (auto-containment when risk $\ge 75\%$) and **DISARMED** (audit-only mode).

**Response `200 OK` (JSON):**
```json
{
  "auto_containment_active": false
}
```

---

### 1.7 `POST /api/contain/{pid}`
Manually issues a simulated or real `SIGSTOP` isolation to a specific process ID.

**Path Parameter:** `pid` (integer)  
**Response `200 OK` (JSON):**
```json
{
  "success": true,
  "pid": 2048
}
```

---

### 1.8 `GET /api/forensics/report`
Generates a structured Incident Response & Mitigation forensic report.

**Response `200 OK` (JSON):**
```json
{
  "incident_id": "IR-1791366402",
  "generated_at": "2026-10-07 09:46:42 UTC",
  "system_risk_level": "CRITICAL",
  "threats_detected": 3,
  "containment_status": "CONTAINED",
  "containment_latency": "2.84 ms",
  "compromised_nodes": [
    {
      "pid": 2048,
      "ppid": 1024,
      "process": "sh",
      "cmdline": "/bin/sh -c 'whoami'",
      "user": "www-data",
      "risk_score": 78.07,
      "status": "CONTAINED",
      "mitre_techniques": [
        "T1059.004 - Unix Shell Spawned by Non-Interactive Daemon"
      ],
      "reasons": [
        "Abnormal ancestry: Shell spawned directly by daemon 'gunicorn'"
      ]
    }
  ],
  "telemetry_events_captured": 5
}
```

---

## ⚡ 2. WebSocket Telemetry Protocol

**Endpoint:** `ws://localhost:8000/ws/telemetry`

The dashboard connects to this WebSocket to receive live eBPF telemetry and graph updates in real time.

### Message Types:

#### 1. `INITIAL_STATE`
Sent upon connection handshake. Contains the current graph nodes, edges, and risk metrics.
```json
{
  "type": "INITIAL_STATE",
  "graph_state": { "nodes": [...], "edges": [...], "system_risk_score": 8.0 }
}
```

#### 2. `TELEMETRY_EVENT`
Sent every time a kernel event is traced and evaluated.
```json
{
  "type": "TELEMETRY_EVENT",
  "event": {
    "timestamp": 1791366400.12,
    "hook": "sys_enter_openat",
    "pid": 2060,
    "ppid": 2048,
    "comm": "sh",
    "target": "/etc/shadow",
    "severity": "CRITICAL",
    "description": "Attempted read on shadow credential store"
  },
  "node": { ... },
  "graph_state": { ... },
  "alert": "PROCESS ISOLATED: PID 2048 halted via SIGSTOP. Latency: 2.84ms"
}
```

#### 3. `CONTAINMENT_TRIGGERED`
Sent when a process is isolated manually or automatically.
```json
{
  "type": "CONTAINMENT_TRIGGERED",
  "pid": 2048,
  "graph_state": { ... },
  "alert": "MANUAL ISOLATE: PID 2048 suspended via SIGSTOP"
}
```

#### 4. `GRAPH_RESET`
Sent when the system baseline is restored.

---

## 🛠️ 3. How to Make Custom Changes on Linux

All backend logic is modular and easy to edit in VS Code, Nano, or Vim.

### A. How to Add a New Attack Step
Open `backend/simulator.py` and navigate to `run_attack_scenario()`:
Add an entry to `attack_steps`:
```python
{
    "hook": "sys_enter_execve",
    "pid": 2088,
    "ppid": 2048,
    "comm": "nmap",
    "target": "nmap -sT 192.168.1.0/24",
    "severity": "CRITICAL",
    "desc": "Lateral network port scan attempted from compromised host"
}
```

### B. How to Add a New Detection Rule / MITRE Technique
Open `backend/engine.py`:
1. Add your technique to `MITRE_CATALOG`:
```python
"T1046": MitreTechnique(id="T1046", tactic="Discovery", name="Network Service Scanning"),
```
2. Add your evaluation logic inside `process_event(self, event)`:
```python
# RULE: Network Port Scan Utility (T1046)
if event.hook == "sys_enter_execve" and event.comm in ["nmap", "masscan", "zmap"]:
    node.risk_score += 35.0
    node.anomaly_reasons.append(f"Network discovery tool '{event.comm}' executed")
    node.mitre_tags.append(MITRE_CATALOG["T1046"])
```

### C. How to Adjust Containment Thresholds
In `backend/engine.py`:
```python
class BehavioralEngine:
    def __init__(self):
        ...
        self.containment_threshold: float = 75.0  # Change threshold here (0 - 100)
```

### D. Optional: Real Linux Process Suspension (`kill -STOP`)
If you want to actually suspend a real Linux process when containment triggers:
In `backend/engine.py` inside `isolate_process(self, pid)`:
```python
import os
import signal

def isolate_process(self, pid: int) -> bool:
    try:
        # Sends SIGSTOP to halt execution in Linux
        os.kill(pid, signal.SIGSTOP)
    except ProcessLookupError:
        pass
    ...
```
