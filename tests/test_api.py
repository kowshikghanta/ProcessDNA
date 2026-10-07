"""
Integration tests for ProcessDNA REST API Endpoints.
"""

import unittest
from fastapi.testclient import TestClient
from backend.server import app

class TestAPIEndpoints(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def test_get_dashboard_html(self):
        """Verifies root endpoint serves the HTML dashboard."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("ProcessDNA", response.text)
        self.assertIn("eBPF Sentinel", response.text)

    def test_get_state_endpoint(self):
        """Verifies /api/state returns valid graph state schema."""
        response = self.client.get("/api/state")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        self.assertIn("system_risk_score", data)
        self.assertIn("auto_containment_active", data)

    def test_reset_endpoint(self):
        """Verifies /api/reset clears state and restores clean baseline."""
        response = self.client.post("/api/reset")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "reset")
        self.assertEqual(len(data["graph_state"]["nodes"]), 4)

    def test_toggle_containment_endpoint(self):
        """Verifies toggling active defense switch."""
        # Toggle once
        res1 = self.client.post("/api/toggle-containment")
        self.assertEqual(res1.status_code, 200)
        state1 = res1.json()["auto_containment_active"]

        # Toggle back
        res2 = self.client.post("/api/toggle-containment")
        self.assertEqual(res2.status_code, 200)
        state2 = res2.json()["auto_containment_active"]
        self.assertNotEqual(state1, state2)

    def test_contain_process_endpoint(self):
        """Verifies manual process isolation via API."""
        response = self.client.post("/api/contain/1024")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["success"])

        # Test non-existent PID
        bad_res = self.client.post("/api/contain/999999")
        self.assertEqual(bad_res.status_code, 404)

    def test_forensics_report_endpoint(self):
        """Verifies /api/forensics/report endpoint returns incident report."""
        response = self.client.get("/api/forensics/report")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("incident_id", data)
        self.assertIn("threats_detected", data)

if __name__ == "__main__":
    unittest.main()
