import hashlib
import tempfile
import unittest
from unittest.mock import Mock

from panel.core import Error, write_json
from panel.go_bridge import run
from panel.service import Service


class GoBridgeTests(unittest.TestCase):
    def test_go_dashboard_revision_reaches_original_planner(self):
        with tempfile.TemporaryDirectory() as folder:
            service = Service(folder, Mock())
            service.ts.snapshot = Mock(return_value={"prefs": {}, "backend_state": "Running"})
            current = {"mode": "selected", "bridge": "br0", "devices": ["192.0.2.10 02:00:00:00:00:01"],
                       "subnets": ["198.51.100.0/24"], "grants": {"192.0.2.10 02:00:00:00:00:01": ["198.51.100.0/24"]},
                       "annotations": {"router": "Тест"}}
            write_json(service.state / "lan-access.json", current)
            # Compact bytes in the same key order emitted by Go's JSON encoder.
            canonical = '{"annotations":{"router":"Тест"},"bridge":"br0","devices":["192.0.2.10 02:00:00:00:00:01"],"grants":{"192.0.2.10 02:00:00:00:00:01":["198.51.100.0/24"]},"mode":"selected","subnets":["198.51.100.0/24"]}'
            revision = hashlib.sha256(canonical.encode()).hexdigest()
            request = {"action": "lan_access", "params": {"mode": "off", "bridge": "br0", "devices": [], "subnets": []}, "lan_revision": revision}
            preview = run(service, "plan", request)
            self.assertEqual(preview["private"]["lan_revision"], current)
            self.assertNotIn("private", preview["public"])
            # Simulate another admin changing the grant after the dashboard was read.
            current["grants"] = {}
            write_json(service.state / "lan-access.json", current)
            with self.assertRaises(Error) as raised:
                run(service, "plan", request)
            self.assertEqual(raised.exception.status, 409)

    def test_all_maintenance_tasks_run_after_one_failure(self):
        service = Mock()
        service.maintain_lan_access.side_effect = OSError("unavailable")
        self.assertEqual(run(service, "maintenance", {}), {"lan_access":"OSError"})
        service.panel_updater.recover.assert_called_once_with()
        service.maintain_policies.assert_called_once_with()
        service.maintain_egress.assert_called_once_with()
