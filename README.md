# ProcessDNA: Behavioral Intrusion Detection at the OS Level

> **eBPF Sentinel Engine & Process Ancestry Graph Platform**  
> Built for winning the Cybersecurity Hackathon.

---

## 🚀 Quickstart (One Command)

Run the entire application with:

```bash
python run.py
```

This will automatically:
1. Start the **FastAPI + WebSocket** server on `http://localhost:8000`.
2. Open your web browser directly to the **ProcessDNA SOC Dashboard**.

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
5. **Instant Incident Forensics:** Generates full SOC incident response reports with one click.

---

## 🕹️ Dashboard Controls

- **`Simulate Attack (RCE -> LotL -> Exfil)`**: Triggers a multi-stage Living-off-the-Land attack sequence. Watch the graph transition from `🟢 Normal` to `🟡 Suspicious` to `🔴 Compromised` to `🟣 Contained`.
- **`Simulate Benign Traffic`**: Runs legitimate daemon tasks to show the stable 0-15% baseline.
- **`Scan Host OS Processes`**: Samples real processes running on your local machine into the graph.
- **`Reset Baseline`**: Restores the clean default system state.
- **`Active Defense Toggle`**: Switches between Automated Enforcement mode and Audit-Only mode.
- **`Incident Forensics Report`**: Displays the full JSON incident report for security teams.

---

## 📁 Repository Structure

```
d:/HACKVIBE2.0/
├── backend/
│   ├── engine.py       # Graph correlation, anomaly scoring, MITRE mapping
│   ├── models.py       # Pydantic data schemas
│   ├── server.py       # FastAPI & WebSocket server
│   └── simulator.py    # Multi-stage attack progression & telemetry generator
├── frontend/
│   └── index.html      # Dark-mode SOC dashboard with Vis-Network graph
├── docs/
│   └── PITCH_SCRIPT.md # 3-minute stage pitch script + judge Q&A armor
├── run.py              # Single launcher script
└── README.md           # Documentation
```
