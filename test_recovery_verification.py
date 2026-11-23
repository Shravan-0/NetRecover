import unittest
from types import SimpleNamespace

from recovery_verification import connectivity


class RecoveryVerificationTests(unittest.TestCase):
    def test_sweep_is_never_truncated_when_deadline_expires_mid_sweep(self):
        hosts = [SimpleNamespace(name=f"h{i}") for i in range(1, 9)]
        now = [0.0]
        def ping(source, target):
            now[0] += 2.0
            return {"source": source.name, "target": target.name, "passed": True}
        result = connectivity(hosts, ping, timeout=5, clock=lambda: now[0],
                              sleep=lambda _: None)
        self.assertTrue(result["verified"])
        self.assertEqual(result["passed"], 56)
        self.assertEqual(result["total"], 56)
        self.assertEqual(len(result["checks"]), 56)

    def test_failed_full_sweep_is_reported_as_56_pairs(self):
        hosts = [SimpleNamespace(name=f"h{i}") for i in range(1, 9)]
        result = connectivity(hosts, lambda s, t: {"passed": False},
                              timeout=0)
        self.assertFalse(result["verified"])
        self.assertEqual(result["passed"], 0)
        self.assertEqual(result["total"], 56)
        self.assertEqual(len(result["checks"]), 56)


if __name__ == "__main__":
    unittest.main(verbosity=2)
