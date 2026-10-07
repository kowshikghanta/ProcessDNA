"""
Unit tests for ProcessDNA Behavioral Engine, Risk Propagation, and Auto-Containment.
"""

import unittest
from backend.engine import BehavioralEngine
from backend.models import SyscallEvent

class TestBehavioralEngine(unittest.TestCase):
    def setUp(self):
        self.engine = BehavioralEngine()

    def test_baseline_initialization(self):
        """Verifies clean baseline nodes and risk scores below 10%."""
        state = self.engine.get_state()
        self.assertEqual(len(state.nodes), 4)
        self.assertEqual(len(state.edges), 3)
        self.assertLessEqual(state.system_risk_score, 10.0)
        self.assertEqual(state.active_threats, 0)
        self.assertEqual(state.contained_threats, 0)

        # Check critical baseline nodes exist
        pids = [n.pid for n in state.nodes]
        self.assertIn(1, pids)     # systemd
        self.assertIn(812, pids)   # nginx
        self.assertIn(1024, pids)  # gunicorn
        self.assertIn(950, pids)   # postgres

    def test_rce_shell_spawn_detection(self):
        """Tests that a web daemon spawning an interactive shell triggers MITRE T1059 and increases risk."""
        event = SyscallEvent(
            hook="sys_enter_execve",
            pid=2048,
            ppid=1024,  # Parent is gunicorn
            comm="sh",
            target="/bin/sh -c 'whoami'",
            severity="SUSPICIOUS",
            description="Anomalous child process spawned by web daemon"
        )

        node, alert = self.engine.process_event(event)
        self.assertEqual(node.comm, "sh")
        self.assertGreaterEqual(node.risk_score, 45.0)
        self.assertEqual(node.status, "SUSPICIOUS")
        self.assertTrue(any(t.id == "T1059.004" for t in node.mitre_tags))
        self.assertTrue(any("Abnormal ancestry" in r for r in node.anomaly_reasons))

    def test_credential_theft_detection(self):
        """Tests that accessing /etc/shadow triggers MITRE T1003.008 and elevates risk score."""
        # 1. Spawn shell
        self.engine.process_event(SyscallEvent(
            hook="sys_enter_execve", pid=2048, ppid=1024, comm="sh",
            target="/bin/sh", severity="SUSPICIOUS", description="Shell spawn"
        ))

        # 2. Touch shadow file
        event = SyscallEvent(
            hook="sys_enter_openat",
            pid=2060,
            ppid=2048,
            comm="sh",
            target="/etc/shadow",
            severity="CRITICAL",
            description="Attempted read on shadow credential store"
        )
        node, alert = self.engine.process_event(event)
        self.assertTrue(any(t.id == "T1003.008" for t in node.mitre_tags))
        self.assertGreaterEqual(node.risk_score, 50.0)

    def test_parent_risk_propagation_and_auto_containment(self):
        """Tests that cumulative child exploits propagate risk up the ancestry chain and trigger auto-containment."""
        # Ensure auto-containment is active
        self.engine.auto_containment_active = True
        self.engine.containment_threshold = 75.0

        # Step 1: Shell spawn under gunicorn
        self.engine.process_event(SyscallEvent(
            hook="sys_enter_execve", pid=2048, ppid=1024, comm="sh",
            target="/bin/sh", severity="SUSPICIOUS", description="Shell spawn"
        ))

        # Step 2: Recon utility
        self.engine.process_event(SyscallEvent(
            hook="sys_enter_execve", pid=2055, ppid=2048, comm="whoami",
            target="/usr/bin/whoami", severity="SUSPICIOUS", description="Recon"
        ))

        # Step 3: Credential access
        self.engine.process_event(SyscallEvent(
            hook="sys_enter_openat", pid=2060, ppid=2048, comm="sh",
            target="/etc/shadow", severity="CRITICAL", description="Shadow read"
        ))

        # Step 4: Exfiltration via curl
        node, alert = self.engine.process_event(SyscallEvent(
            hook="sys_enter_connect", pid=2072, ppid=2048, comm="curl",
            target="185.220.101.5:443 (RU_MALICIOUS_C2)", severity="CRITICAL", description="C2 Exfil"
        ))

        state = self.engine.get_state()
        self.assertGreaterEqual(state.system_risk_score, 75.0)
        self.assertGreaterEqual(state.contained_threats, 1)

        # Check that rogue parent (PID 2048) was contained
        rogue_shell = self.engine.nodes.get("2048")
        self.assertIsNotNone(rogue_shell)
        self.assertTrue(rogue_shell.isolated)
        self.assertEqual(rogue_shell.status, "CONTAINED")
        self.assertIsNotNone(state.containment_latency_ms)

    def test_forensic_report_generation(self):
        """Verifies structure and metadata in generated incident forensics reports."""
        # Trigger an attack event
        self.engine.process_event(SyscallEvent(
            hook="sys_enter_execve", pid=3000, ppid=1024, comm="sh",
            target="/bin/sh", severity="CRITICAL", description="Attack"
        ))
        self.engine.isolate_process(3000)

        report = self.engine.generate_forensic_report()
        self.assertIn("incident_id", report)
        self.assertIn("generated_at", report)
        self.assertIn("compromised_nodes", report)
        self.assertGreaterEqual(report["threats_detected"], 1)
        self.assertEqual(report["containment_status"], "CONTAINED")

    def test_manual_isolate_process(self):
        """Tests that manual isolation updates state to CONTAINED."""
        success = self.engine.isolate_process(1024)
        self.assertTrue(success)
        node = self.engine.nodes["1024"]
        self.assertTrue(node.isolated)
        self.assertEqual(node.status, "CONTAINED")

        # Test non-existent PID
        fail = self.engine.isolate_process(999999)
        self.assertFalse(fail)

if __name__ == "__main__":
    unittest.main()
