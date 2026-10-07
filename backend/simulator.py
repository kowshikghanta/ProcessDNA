"""
ProcessDNA Attack & Workload Simulator
Generates realistic eBPF telemetry feeds for demonstrations.
"""

import asyncio
import time
import psutil
from typing import Callable, Coroutine
from backend.models import SyscallEvent
from backend.engine import BehavioralEngine, MITRE_CATALOG

class TelemetrySimulator:
    def __init__(self, engine: BehavioralEngine):
        self.engine = engine
        self.is_running = False

    async def run_attack_scenario(self, broadcast_callback: Callable[[dict], Coroutine]):
        """
        Executes a multi-stage Living-off-the-Land (LotL) attack progression.
        Demonstrates the transition from Normal (Green) -> Suspicious (Yellow) -> Compromised (Red).
        """
        self.is_running = True

        attack_steps = [
            # 1. Normal traffic before exploit
            {
                "hook": "sys_enter_openat",
                "pid": 1024,
                "ppid": 1,
                "comm": "gunicorn",
                "target": "/var/www/app/templates/index.html",
                "severity": "INFO",
                "desc": "Legitimate web request processing"
            },
            # 2. Remote Code Execution (RCE) payload spawns shell
            {
                "hook": "sys_enter_execve",
                "pid": 2048,
                "ppid": 1024,
                "comm": "sh",
                "target": "/bin/sh -c 'whoami'",
                "severity": "SUSPICIOUS",
                "desc": "Anomalous child process spawned by web daemon"
            },
            # 3. Discovery / Reconnaissance
            {
                "hook": "sys_enter_execve",
                "pid": 2055,
                "ppid": 2048,
                "comm": "whoami",
                "target": "/usr/bin/whoami",
                "severity": "SUSPICIOUS",
                "desc": "Identity discovery check executed from shell"
            },
            # 4. Credential Access Attempt (Private Key / Shadow)
            {
                "hook": "sys_enter_openat",
                "pid": 2060,
                "ppid": 2048,
                "comm": "sh",
                "target": "/etc/shadow",
                "severity": "CRITICAL",
                "desc": "Attempted read on shadow credential store"
            },
            # 5. Outbound C2 Socket Connection
            {
                "hook": "sys_enter_connect",
                "pid": 2072,
                "ppid": 2048,
                "comm": "curl",
                "target": "185.220.101.5:443 (RU_MALICIOUS_C2)",
                "severity": "CRITICAL",
                "desc": "Outbound exfiltration channel established via curl"
            }
        ]

        for step in attack_steps:
            if not self.is_running:
                break

            event = SyscallEvent(
                timestamp=time.time(),
                hook=step["hook"],
                pid=step["pid"],
                ppid=step["ppid"],
                comm=step["comm"],
                target=step["target"],
                severity=step["severity"],
                description=step["desc"]
            )

            updated_node, alert_message = self.engine.process_event(event)

            payload = {
                "type": "TELEMETRY_EVENT",
                "event": event.model_dump(),
                "node": updated_node.model_dump(),
                "graph_state": self.engine.get_state().model_dump(),
                "alert": alert_message
            }

            await broadcast_callback(payload)
            await asyncio.sleep(1.4)  # cinematic delay for audience and judges to observe

        self.is_running = False

    async def run_benign_scenario(self, broadcast_callback: Callable[[dict], Coroutine]):
        """
        Simulates standard, authorized workload operations to demonstrate low false-positive baseline.
        """
        self.is_running = True

        benign_steps = [
            {
                "hook": "sys_enter_openat",
                "pid": 812,
                "ppid": 1,
                "comm": "nginx",
                "target": "/etc/nginx/mime.types",
                "severity": "INFO",
                "desc": "Nginx reloading config mime definitions"
            },
            {
                "hook": "sys_enter_openat",
                "pid": 950,
                "ppid": 1,
                "comm": "postgres",
                "target": "/var/lib/postgresql/data/base/16384",
                "severity": "INFO",
                "desc": "PostgreSQL query page read operation"
            },
            {
                "hook": "sys_enter_openat",
                "pid": 1024,
                "ppid": 1,
                "comm": "gunicorn",
                "target": "/tmp/session_cache.db",
                "severity": "INFO",
                "desc": "Gunicorn worker updating session cache"
            }
        ]

        for step in benign_steps:
            if not self.is_running:
                break

            event = SyscallEvent(
                timestamp=time.time(),
                hook=step["hook"],
                pid=step["pid"],
                ppid=step["ppid"],
                comm=step["comm"],
                target=step["target"],
                severity=step["severity"],
                description=step["desc"]
            )

            updated_node, alert_message = self.engine.process_event(event)

            payload = {
                "type": "TELEMETRY_EVENT",
                "event": event.model_dump(),
                "node": updated_node.model_dump(),
                "graph_state": self.engine.get_state().model_dump(),
                "alert": alert_message
            }

            await broadcast_callback(payload)
            await asyncio.sleep(1.0)

        self.is_running = False

    def load_live_os_processes(self):
        """
        Samples real processes running on the host system, identifies suspicious
        processes (like real_attack_demo.py), and links them into the ancestry graph.
        """
        self.engine.reset_baseline()
        sampled = 0
        suspicious_keywords = ["real_attack_demo", "attack_demo", "mimikatz", "payload", "malicious", "exfil"]

        # 1. Scan for any suspicious live process first
        for proc in psutil.process_iter(['pid', 'ppid', 'name', 'username', 'cmdline']):
            try:
                info = proc.info
                pid = info['pid']
                ppid = info['ppid'] or 1
                name = info['name'] or 'process'
                cmdline = " ".join(info['cmdline'] or [name]).lower()
                user = (info['username'] or 'system').split('\\')[-1]

                if any(kw in cmdline for kw in suspicious_keywords) or any(kw in name.lower() for kw in suspicious_keywords):
                    # Flag this real process as COMPROMISED!
                    node = self.engine.add_node(
                        pid=pid,
                        ppid=ppid,
                        comm=f"{name} [REAL]",
                        cmdline=" ".join(info['cmdline'] or [name]),
                        user=user,
                        risk_score=88.5
                    )
                    node.status = "COMPROMISED"
                    node.anomaly_reasons.append("Real host OS process: Detected 'real_attack_demo' payload matching Living-off-the-Land profile")
                    node.mitre_tags.append(MITRE_CATALOG["T1059.004"])
                    node.mitre_tags.append(MITRE_CATALOG["T1003.008"])

                    # Log to event stream
                    self.engine.event_log.append(SyscallEvent(
                        timestamp=time.time(),
                        hook="sys_enter_execve",
                        pid=pid,
                        ppid=ppid,
                        comm=name,
                        target="real_attack_demo.py (Credential Exfiltration Payload)",
                        severity="CRITICAL",
                        description="Real host process detected executing suspicious script"
                    ))

                    # Connect to parent or root
                    parent_id = str(ppid) if str(ppid) in self.engine.nodes else "1"
                    self.engine.edges.append(
                        self.engine.edges[0].__class__(source=parent_id, target=str(pid), relation="spawns")
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # 2. Sample 8-10 regular background processes to complete the tree
        for proc in psutil.process_iter(['pid', 'ppid', 'name', 'username', 'cmdline']):
            try:
                info = proc.info
                pid = info['pid']
                ppid = info['ppid'] or 1
                name = info['name'] or 'process'
                cmdline = " ".join(info['cmdline'] or [name])
                user = (info['username'] or 'system').split('\\')[-1]

                if pid > 4 and str(pid) not in self.engine.nodes and sampled < 10:
                    self.engine.add_node(
                        pid=pid,
                        ppid=ppid,
                        comm=name,
                        cmdline=cmdline[:50],
                        user=user,
                        risk_score=min(18.0, float(pid % 20))
                    )
                    parent_id = str(ppid) if str(ppid) in self.engine.nodes else "1"
                    self.engine.edges.append(
                        self.engine.edges[0].__class__(source=parent_id, target=str(pid), relation="spawns")
                    )
                    sampled += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def stop(self):
        self.is_running = False
