import unittest
from zt_pipeline import preprocess, worker_m365, watchdog, build_ciso_report

class _HealthyGraph:
    def get_mfa_report(self, tid):
        return {"coverage": 0.98}
    def get_conditional_access_policies(self, tid):
        return [{"name": "Block-Legacy-Auth"}]
    def get_secure_score(self, tid):
        return {"current": 74, "delta": -4}

class _FlakyGraph:
    def get_mfa_report(self, tid):
        raise TimeoutError("Graph MFA timeout")
    def get_conditional_access_policies(self, tid):
        return [{"name": "Block-Legacy-Auth"}]
    def get_secure_score(self, tid):
        return {"current": 62, "delta": -12}

class TestNetSecureProPipeline(unittest.TestCase):
    def _base_raw(self):
        return {
            "event_id": "evt-2026-09-10-00417",
            "tenant_id": "client-sante-042",
            "event_type": "anomalous_signin",
            "timestamp": "2026-09-10T14:22:07Z",
            "source_ip": "185.220.101.4",
            "geo_country": "RO",
            "risk_score": 0.87,
            "affected_resource_type": "mailbox",
            "affected_resource_id": "user@hopital.ca",
            "mfa_status": "failed",
            "conditional_access_policy": "block-legacy-auth",
            "related_secure_score_delta": -12,
        }

    def test_preprocess_strips_pii_and_hashes_ids(self):
        raw = self._base_raw()
        raw["leaked_email"] = "patient.test@hopital.ca"
        clean = preprocess(raw, "salt-test")
        self.assertTrue(clean["raw_data_excluded"])
        self.assertNotIn("source_ip", clean)
        self.assertNotIn("affected_resource_id", clean)
        self.assertNotIn("leaked_email", clean)
        self.assertTrue(clean["source_ip_hash"].startswith("sha256:"))
        self.assertTrue(clean["affected_resource_id_hash"].startswith("sha256:"))

    def test_watchdog_blocks_secret_deterministically(self):
        clean = preprocess(self._base_raw(), "salt-test")
        w = worker_m365(_HealthyGraph(), clean["tenant_id"])
        w["findings"][0]["evidence"]["token_leak"] = "sk-test-fake-secret-12345"
        dec = watchdog(clean, w, llm_conf=0.99)
        self.assertEqual(dec["path"], "blocked_by_rules")
        self.assertIn("secret:sk", dec["reason"])

    def test_watchdog_gray_zone_routing(self):
        raw = self._base_raw()
        raw["risk_score"] = 0.55
        clean = preprocess(raw, "salt-test")
        w = worker_m365(_HealthyGraph(), clean["tenant_id"])
        self.assertEqual(watchdog(clean, w, llm_conf=None)["path"], "escalated_human")
        self.assertEqual(watchdog(clean, w, llm_conf=0.80)["path"], "llm_evaluation_approved")
        self.assertEqual(watchdog(clean, w, llm_conf=0.60)["path"], "escalated_human")

    def test_partial_worker_reflects_in_ciso_report(self):
        clean = preprocess(self._base_raw(), "salt-test")
        w = worker_m365(_FlakyGraph(), clean["tenant_id"])
        dec = watchdog(clean, w)
        report = build_ciso_report(clean, w, dec)
        self.assertTrue(w["partial"])
        self.assertEqual(report["limits"]["missing_sources"], ["M365-MFA-001:Graph MFA timeout"])
        self.assertIn("limites_analyse", report)

if __name__ == "__main__":
    unittest.main()
