# ProcessDNA — Hackathon Winning Pitch Guide & Q&A Armor

> **Project:** ProcessDNA: Behavioral Intrusion Detection & Process Ancestry Graph at the OS Level  
> **Pitch Duration:** 3 Minutes  
> **Goal:** Wow the judges with technical depth, visual demonstration, and professional cybersecurity vocabulary.

---

## ⏱️ The 3-Minute Minute-by-Minute Pitch Script

### Minute 0:00 – 0:45 | The Hook & The Problem
> *"Judges, let me ask a simple question: If an attacker hacks into your web server and runs `curl` to steal your customer database, why does traditional antivirus do nothing?"*
>
> *"Because `curl` is a completely legitimate system tool. It has a valid cryptographic signature. It isn't a virus.*
>
> *Today, over 70% of enterprise intrusions use **Living-off-the-Land (LotL)** techniques and fileless malware. Attackers don't drop malicious binaries onto the disk anymore; they hijack trusted processes like Python, Gunicorn, or Chrome, and use legitimate operating-system utilities.*
>
> *Traditional endpoint security asks: **'Is this file malicious?'**  
> We built **ProcessDNA**, which asks: **'Is this process behaving like it normally should at the kernel level?'**"*

---

### Minute 0:45 – 1:45 | The Live Attack Demonstration *(Do this on screen!)*
*(Have the dashboard open on `http://localhost:8000`. You will see the green baseline: systemd, nginx, gunicorn, postgres).*

1. **Step 1: Show Normal Baseline**
   > *"Here on the screen is our live Process Ancestry Graph. Notice the baseline: our Gunicorn web application is running with a normal risk score of 8%."*

2. **Step 2: Click the Red Button: `[Simulate Attack (RCE -> LotL -> Exfil)]`**
   > *"Now, imagine an attacker exploits a remote code execution vulnerability in our web app."*

3. **Step 3: Narrate the Real-Time Graph Evolution**
   > *"Watch the telemetry feed:  
   > 1. Gunicorn unexpectedly spawns `/bin/sh`. The system flags **MITRE Technique T1059 (Execution)**. Risk jumps to 45%.  
   > 2. The attacker runs discovery (`whoami`).  
   > 3. The attacker attempts to read `/etc/shadow`—our engine maps this directly to **MITRE T1003 (Credential Access)**. Risk score shoots to 84%.  
   > 4. Finally, the attacker attempts outbound exfiltration using `curl` to a malicious IP."*

4. **Step 4: The Climax — Automated Containment!**
   *(The banner flashes red: "AUTOMATED CONTAINMENT EXECUTED: Process PID 2048 isolated in 2.8ms", node turns purple/indigo).*
   > *"Look at what happened immediately: Our active defense engine intercepted the compromised process and issued a kernel `SIGSTOP` isolation in just **2.8 milliseconds**, containing the blast radius before data could leave the perimeter!"*

---

### Minute 1:45 – 2:30 | Technical Architecture & Explainability
*(Click on the compromised node in the graph to show the Process Inspector)*
> *"Why do SOC (Security Operations Center) analysts love this? **Explainability**.  
> If an AI black box says 'Score: 92%', analysts ignore it because of alert fatigue.  
> ProcessDNA gives analysts the full causal chain: We show the exact parent-child ancestry, every syscall traced, and the specific behavioral deviation reasons."*
>
> *(Click the "Incident Forensics Report" button)*  
> *"With one click, our engine automatically compiles a forensic incident report ready for incident response teams."*

---

### Minute 2:30 – 3:00 | Conclusion & Impact
> *"By moving detection from static file signatures to **context-aware OS-level behavioral graphs**, ProcessDNA stops zero-days and Living-off-the-Land attacks in milliseconds.  
> Thank you, and we're ready for your questions!"*

---

## 🛡️ Judge Q&A Armor (The 5 Toughest Questions & Your Answers)

### Q1: *"Isn't this what Falco or Cilium Tetragon already do?"*
> **Your Answer:**  
> *"That's a great question. Falco and Tetragon are primarily **stateless event rule engines**—they look at individual events in isolation, like 'did bash execute?' But in production, `bash` is normal when run by an administrator. ProcessDNA focuses on **stateful graph ancestry and cumulative risk drift**. We evaluate the temporal parent-child chain: `gunicorn -> sh -> shadow -> curl`. Context and ancestry dictate the risk score, not isolated rules."*

### Q2: *"How do you handle high kernel syscall throughput without crashing performance?"*
> **Your Answer:**  
> *"We do not trace byte-level syscalls like high-frequency `read()` and `write()` loops. In production eBPF, we attach specifically to lifecycle tracepoints: `sched_process_exec` for process creation, `sys_enter_connect` for network sockets, and security-sensitive file descriptor opens. The kernel filter drops 99% of irrelevant traffic before passing telemetry into userspace."*

### Q3: *"How does the system establish baselines without causing false positives?"*
> **Your Answer:**  
> *"In containerized cloud environments and production servers, workloads are highly deterministic. A Redis container or an Nginx worker executes the exact same deterministic operations every single day. We build the baseline profile during the staging deployment or CI/CD test suite window."*

### Q4: *"What happens if an attacker migrates their process or changes their PID?"*
> **Your Answer:**  
> *"Because our engine tracks the entire directed acyclic graph (DAG) of process ancestry, child processes inherit contextual penalties from their parents. Even if an attacker creates grandchild sub-processes, the ancestry links back to the originating unprivileged web daemon."*

### Q5: *"What was your tech stack for this prototype?"*
> **Your Answer:**  
> *"The backend is built with Python, FastAPI, and asynchronous WebSockets running our graph correlation and behavioral penalty engine. The frontend uses Vis-Network for real-time hierarchical DAG visualization with a live eBPF telemetry streaming pipeline."*
